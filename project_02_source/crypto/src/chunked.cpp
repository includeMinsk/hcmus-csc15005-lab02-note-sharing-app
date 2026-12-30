// chunked.cpp - Ma hoa theo khoi AES-256-GCM (dinh dang trong include/crypto/chunked.h).
#include "crypto/chunked.h"

#include <algorithm>
#include <cstring>
#include <istream>
#include <limits>
#include <ostream>

#include "crypto/primitives.h"
#include "internal.h"

namespace crypto {
namespace {

constexpr char kMagic[4] = {'N', 'O', 'T', 'E'};

Bytes make_nonce(const ChunkHeader& h, std::uint32_t index) {
  Bytes n(h.nonce_prefix.begin(), h.nonce_prefix.end());
  detail::put_be32(n, index);
  return n;
}

Bytes make_aad(const Bytes& header_bytes, std::uint32_t index, bool is_last) {
  Bytes aad = header_bytes;
  detail::put_be32(aad, index);
  aad.push_back(is_last ? 0x01 : 0x00);
  return aad;
}

void check_chunk_size(std::uint32_t cs) {
  if (cs == 0 || cs > kMaxChunkSize) {
    detail::fail(ErrorCode::InvalidArgument, "chunk size must be in 1..65536");
  }
}

// Doc toi da n byte; tra ve so byte doc duoc (it hon n chi khi het luong).
std::size_t read_some(std::istream& in, std::uint8_t* buf, std::size_t n) {
  in.read(reinterpret_cast<char*>(buf), static_cast<std::streamsize>(n));
  return static_cast<std::size_t>(in.gcount());
}

// badbit = loi doc that su (khac voi EOF). Phai chan lai: neu coi la EOF thi
// encrypt_stream se tao ra mot tep ma hoa "hop le" nhung bi cat cut.
void check_input(std::istream& in) {
  if (in.bad()) detail::fail(ErrorCode::InternalError, "input stream read failed");
}

void write_all(std::ostream& out, const std::uint8_t* p, std::size_t n) {
  out.write(reinterpret_cast<const char*>(p), static_cast<std::streamsize>(n));
  if (!out) detail::fail(ErrorCode::InternalError, "output stream write failed");
}

}  // namespace

// ---- ChunkHeader ----
Bytes ChunkHeader::serialize() const {
  Bytes out(kMagic, kMagic + 4);
  out.push_back(version);
  detail::put_be32(out, chunk_size);
  out.insert(out.end(), nonce_prefix.begin(), nonce_prefix.end());
  return out;
}

ChunkHeader ChunkHeader::parse(ByteView b) {
  if (b.size() != kSerializedSize || std::memcmp(b.data(), kMagic, 4) != 0) {
    detail::fail(ErrorCode::MalformedData, "bad encrypted-note header");
  }
  ChunkHeader h;
  h.version = b.data()[4];
  if (h.version != kChunkFormatVersion) {
    detail::fail(ErrorCode::UnsupportedVersion, "unsupported encrypted-note version");
  }
  h.chunk_size = detail::get_be32(b.data() + 5);
  if (h.chunk_size == 0 || h.chunk_size > kMaxChunkSize) {
    detail::fail(ErrorCode::MalformedData, "invalid chunk size in header");
  }
  std::copy(b.data() + 9, b.data() + 17, h.nonce_prefix.begin());
  return h;
}

// ---- ChunkEncryptor ----
ChunkEncryptor::ChunkEncryptor(ByteView key, std::uint32_t chunk_size) : key_(key) {
  detail::require_size(key, kKeySize, "note key");
  check_chunk_size(chunk_size);
  header_.chunk_size = chunk_size;
  const Bytes prefix = random_bytes(header_.nonce_prefix.size());
  std::copy(prefix.begin(), prefix.end(), header_.nonce_prefix.begin());
  header_bytes_ = header_.serialize();
}

Bytes ChunkEncryptor::encrypt_chunk(ByteView plaintext, bool is_last) {
  if (finished_) detail::fail(ErrorCode::InvalidArgument, "encryption already finished");
  if (plaintext.size() > header_.chunk_size ||
      (!is_last && plaintext.size() != header_.chunk_size)) {
    detail::fail(ErrorCode::InvalidArgument,
                 "non-final chunks must be exactly chunk_size; final chunk at most chunk_size");
  }
  if (!is_last && index_ == std::numeric_limits<std::uint32_t>::max()) {
    detail::fail(ErrorCode::InvalidArgument, "too many chunks");
  }
  Bytes ct = aead_encrypt(key_, make_nonce(header_, index_), make_aad(header_bytes_, index_, is_last),
                          plaintext);
  if (is_last) {
    finished_ = true;
  } else {
    ++index_;
  }
  return ct;
}

// ---- ChunkDecryptor ----
ChunkDecryptor::ChunkDecryptor(ByteView key, ByteView header_bytes)
    : key_(key), header_(ChunkHeader::parse(header_bytes)), header_bytes_(header_bytes.to_bytes()) {
  detail::require_size(key, kKeySize, "note key");
}

Bytes ChunkDecryptor::decrypt_chunk(ByteView ct, bool is_last) {
  if (finished_) detail::fail(ErrorCode::InvalidArgument, "decryption already finished");
  const std::size_t full = std::size_t(header_.chunk_size) + kAesGcmTagSize;
  if (ct.size() < kAesGcmTagSize || ct.size() > full || (!is_last && ct.size() != full)) {
    detail::fail(ErrorCode::MalformedData, "chunk has invalid size");
  }
  Bytes pt = aead_decrypt(key_, make_nonce(header_, index_), make_aad(header_bytes_, index_, is_last), ct);
  if (is_last) {
    finished_ = true;
  } else {
    ++index_;
  }
  return pt;
}

// ---- Luong ----
void encrypt_stream(ByteView key, std::istream& in, std::ostream& out, std::uint32_t chunk_size) {
  ChunkEncryptor enc(key, chunk_size);
  write_all(out, enc.header_bytes().data(), enc.header_bytes().size());
  SecureBytes buf(chunk_size);
  for (;;) {
    const std::size_t got = read_some(in, buf.data(), chunk_size);
    check_input(in);
    const bool is_last = (in.peek() == std::istream::traits_type::eof());
    check_input(in);
    const Bytes ct = enc.encrypt_chunk(ByteView(buf.data(), got), is_last);
    write_all(out, ct.data(), ct.size());
    if (is_last) break;
  }
}

void decrypt_stream(ByteView key, std::istream& in, std::ostream& out) {
  Bytes header(ChunkHeader::kSerializedSize);
  const std::size_t hgot = read_some(in, header.data(), header.size());
  check_input(in);
  if (hgot != header.size()) {
    detail::fail(ErrorCode::MalformedData, "encrypted note too short (header)");
  }
  ChunkDecryptor dec(key, header);
  const std::size_t full = std::size_t(dec.header().chunk_size) + kAesGcmTagSize;
  Bytes buf(full);
  bool first = true;
  for (;;) {
    const std::size_t got = read_some(in, buf.data(), full);
    check_input(in);
    if (got == 0 && first) detail::fail(ErrorCode::AuthFailed, "encrypted note truncated (no chunks)");
    first = false;
    const bool is_last = (in.peek() == std::istream::traits_type::eof());
    check_input(in);
    Bytes pt = dec.decrypt_chunk(ByteView(buf.data(), got), is_last);
    write_all(out, pt.data(), pt.size());
    secure_wipe(pt.data(), pt.size());
    if (is_last) break;
  }
}

// ---- Bo nho ----
Bytes encrypt_buffer(ByteView key, ByteView plaintext, std::uint32_t chunk_size) {
  ChunkEncryptor enc(key, chunk_size);
  Bytes out = enc.header_bytes();
  std::size_t off = 0;
  for (;;) {
    const std::size_t n = std::min<std::size_t>(chunk_size, plaintext.size() - off);
    const bool is_last = (off + n == plaintext.size());
    const Bytes ct = enc.encrypt_chunk(ByteView(plaintext.data() + off, n), is_last);
    out.insert(out.end(), ct.begin(), ct.end());
    off += n;
    if (is_last) break;
  }
  return out;
}

Bytes decrypt_buffer(ByteView key, ByteView encrypted) {
  if (encrypted.size() < ChunkHeader::kSerializedSize) {
    detail::fail(ErrorCode::MalformedData, "encrypted note too short (header)");
  }
  ChunkDecryptor dec(key, ByteView(encrypted.data(), ChunkHeader::kSerializedSize));
  const std::size_t full = std::size_t(dec.header().chunk_size) + kAesGcmTagSize;
  std::size_t off = ChunkHeader::kSerializedSize;
  if (off == encrypted.size()) detail::fail(ErrorCode::AuthFailed, "encrypted note truncated (no chunks)");
  Bytes out;
  for (;;) {
    const std::size_t n = std::min(full, encrypted.size() - off);
    const bool is_last = (off + n == encrypted.size());
    const Bytes pt = dec.decrypt_chunk(ByteView(encrypted.data() + off, n), is_last);
    out.insert(out.end(), pt.begin(), pt.end());
    off += n;
    if (is_last) break;
  }
  return out;
}

}  // namespace crypto
