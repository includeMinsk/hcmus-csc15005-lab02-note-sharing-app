#include <gtest/gtest.h>

#include <algorithm>

#include <sstream>
#include <streambuf>

#include "test_util.h"

using namespace crypto;

namespace {
constexpr std::uint32_t kCs = 16;  // khoi nho de test nhieu khoi
constexpr std::size_t kHdr = ChunkHeader::kSerializedSize;
constexpr std::size_t kFull = kCs + kAesGcmTagSize;
}  // namespace

TEST(Chunked, HeaderRoundTripAndValidation) {
  ChunkHeader h;
  h.chunk_size = 1234;
  h.nonce_prefix = {1, 2, 3, 4, 5, 6, 7, 8};
  const Bytes s = h.serialize();
  ASSERT_EQ(s.size(), kHdr);
  EXPECT_EQ(std::string(s.begin(), s.begin() + 4), "NOTE");
  const ChunkHeader p = ChunkHeader::parse(s);
  EXPECT_EQ(p.chunk_size, 1234u);
  EXPECT_EQ(p.nonce_prefix, h.nonce_prefix);

  Bytes bad = s;
  bad[0] = 'X';
  EXPECT_CRYPTO_ERROR(ChunkHeader::parse(bad), ErrorCode::MalformedData);
  bad = s;
  bad[4] = 2;
  EXPECT_CRYPTO_ERROR(ChunkHeader::parse(bad), ErrorCode::UnsupportedVersion);
  bad = s;
  bad[5] = 0x7f;  // chunk_size khong lo
  EXPECT_CRYPTO_ERROR(ChunkHeader::parse(bad), ErrorCode::MalformedData);
  EXPECT_CRYPTO_ERROR(ChunkHeader::parse(Bytes(5, 0)), ErrorCode::MalformedData);
}

TEST(Chunked, BufferRoundTripAtBoundarySizes) {
  const Bytes key = random_bytes(32);
  for (std::size_t n : {0, 1, 15, 16, 17, 31, 32, 33, 160, 1000}) {
    const Bytes pt = random_bytes(n);
    const Bytes enc = encrypt_buffer(key, pt, kCs);
    const std::size_t chunks = n == 0 ? 1 : (n + kCs - 1) / kCs;
    EXPECT_EQ(enc.size(), kHdr + n + chunks * kAesGcmTagSize) << "n=" << n;
    EXPECT_EQ(decrypt_buffer(key, enc), pt) << "n=" << n;
  }
}

TEST(Chunked, DefaultChunkSizeLargeBuffer) {
  const Bytes key = random_bytes(32);
  const Bytes pt = random_bytes(3 * kDefaultChunkSize + 123);
  EXPECT_EQ(decrypt_buffer(key, encrypt_buffer(key, pt)), pt);
}

TEST(Chunked, EncryptionIsRandomizedPerFile) {
  const Bytes key = random_bytes(32), pt = bytes_of("same content");
  EXPECT_NE(encrypt_buffer(key, pt), encrypt_buffer(key, pt));  // tien to nonce moi
}

TEST(Chunked, WrongKeyFails) {
  const Bytes enc = encrypt_buffer(random_bytes(32), bytes_of("secret"), kCs);
  EXPECT_CRYPTO_ERROR(decrypt_buffer(random_bytes(32), enc), ErrorCode::AuthFailed);
}

TEST(Chunked, TruncationAtChunkBoundaryIsDetected) {
  const Bytes key = random_bytes(32);
  const Bytes enc = encrypt_buffer(key, random_bytes(kCs * 3), kCs);  // 3 khoi day
  // Cat bo khoi cuoi: khoi 1 tro thanh "cuoi" nhung duoc ma hoa voi co last=0
  const Bytes cut(enc.begin(), enc.end() - kFull);
  EXPECT_CRYPTO_ERROR(decrypt_buffer(key, cut), ErrorCode::AuthFailed);
  // Cat het khoi (chi con header)
  const Bytes only_header(enc.begin(), enc.begin() + kHdr);
  EXPECT_CRYPTO_ERROR(decrypt_buffer(key, only_header), ErrorCode::AuthFailed);
}

TEST(Chunked, TruncationMidChunkIsDetected) {
  const Bytes key = random_bytes(32);
  const Bytes enc = encrypt_buffer(key, random_bytes(40), kCs);
  const Bytes cut(enc.begin(), enc.end() - 3);
  EXPECT_THROW(decrypt_buffer(key, cut), Error);
}

TEST(Chunked, ReorderingChunksIsDetected) {
  const Bytes key = random_bytes(32);
  Bytes enc = encrypt_buffer(key, random_bytes(kCs * 3), kCs);  // khoi 0,1,2
  Bytes swapped = enc;
  std::swap_ranges(swapped.begin() + kHdr, swapped.begin() + kHdr + kFull,
                   swapped.begin() + kHdr + kFull);  // doi khoi 0 va 1
  EXPECT_CRYPTO_ERROR(decrypt_buffer(key, swapped), ErrorCode::AuthFailed);
}

TEST(Chunked, SplicingChunksFromAnotherFileIsDetected) {
  const Bytes key = random_bytes(32);
  Bytes a = encrypt_buffer(key, random_bytes(kCs * 2), kCs);
  const Bytes b = encrypt_buffer(key, random_bytes(kCs * 2), kCs);
  std::copy(b.begin() + kHdr, b.begin() + kHdr + kFull, a.begin() + kHdr);  // khoi 0 cua b vao a
  EXPECT_CRYPTO_ERROR(decrypt_buffer(key, a), ErrorCode::AuthFailed);
}

TEST(Chunked, TamperingAnyByteIsDetected) {
  const Bytes key = random_bytes(32);
  const Bytes enc = encrypt_buffer(key, random_bytes(40), kCs);
  for (std::size_t i = 0; i < enc.size(); ++i) {
    Bytes bad = enc;
    bad[i] ^= 0x01;
    EXPECT_THROW(decrypt_buffer(key, bad), Error) << "byte " << i;
  }
}

TEST(Chunked, AppendingExtraChunkIsDetected) {
  const Bytes key = random_bytes(32);
  Bytes enc = encrypt_buffer(key, random_bytes(kCs * 2), kCs);
  const Bytes extra(enc.end() - kFull, enc.end());
  enc.insert(enc.end(), extra.begin(), extra.end());
  EXPECT_CRYPTO_ERROR(decrypt_buffer(key, enc), ErrorCode::AuthFailed);
}

TEST(Chunked, StreamRoundTripMatchesBufferFormat) {
  const Bytes key = random_bytes(32);
  for (std::size_t n : {0, 1, 16, 17, 32, 100}) {
    const Bytes pt = random_bytes(n);
    std::istringstream in(std::string(pt.begin(), pt.end()));
    std::ostringstream enc_out;
    encrypt_stream(key, in, enc_out, kCs);
    const std::string enc = enc_out.str();
    EXPECT_EQ(enc.size(), kHdr + n + (n == 0 ? 1 : (n + kCs - 1) / kCs) * kAesGcmTagSize);

    std::istringstream enc_in(enc);
    std::ostringstream dec_out;
    decrypt_stream(key, enc_in, dec_out);
    EXPECT_EQ(dec_out.str(), std::string(pt.begin(), pt.end())) << "n=" << n;

    // Cung dinh dang: decrypt_buffer doc duoc ket qua cua encrypt_stream
    EXPECT_EQ(decrypt_buffer(key, bytes_of(enc)), pt);
  }
}

TEST(Chunked, StreamDetectsTruncationAndBadHeader) {
  const Bytes key = random_bytes(32);
  std::istringstream in(std::string(kCs * 3, 'x'));
  std::ostringstream out;
  encrypt_stream(key, in, out, kCs);
  const std::string enc = out.str();

  std::istringstream cut(enc.substr(0, enc.size() - kFull));
  std::ostringstream sink;
  EXPECT_CRYPTO_ERROR(decrypt_stream(key, cut, sink), ErrorCode::AuthFailed);

  std::istringstream tiny("NOTE");
  EXPECT_CRYPTO_ERROR(decrypt_stream(key, tiny, sink), ErrorCode::MalformedData);
}

TEST(Chunked, EncryptorEnforcesChunkRules) {
  const Bytes key = random_bytes(32);
  ChunkEncryptor enc(key, kCs);
  EXPECT_CRYPTO_ERROR(enc.encrypt_chunk(Bytes(5, 0), false), ErrorCode::InvalidArgument);  // khoi giua phai day
  EXPECT_CRYPTO_ERROR(enc.encrypt_chunk(Bytes(kCs + 1, 0), true), ErrorCode::InvalidArgument);
  enc.encrypt_chunk(Bytes(5, 0), true);
  EXPECT_CRYPTO_ERROR(enc.encrypt_chunk(Bytes(5, 0), true), ErrorCode::InvalidArgument);  // da ket thuc
  EXPECT_CRYPTO_ERROR(ChunkEncryptor(key, 0), ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(ChunkEncryptor(key, kMaxChunkSize + 1), ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(ChunkEncryptor(Bytes(16, 0), kCs), ErrorCode::InvalidArgument);
}

namespace {
// Luong nguon phuc vu het du lieu roi bao loi doc (badbit), khong phai EOF.
class FailingBuf : public std::streambuf {
 public:
  explicit FailingBuf(std::string d) : data_(std::move(d)) {}

 protected:
  int_type underflow() override {
    if (!served_) {
      served_ = true;
      setg(&data_[0], &data_[0], &data_[0] + data_.size());
      return traits_type::to_int_type(data_[0]);
    }
    throw std::ios_base::failure("simulated read error");
  }

 private:
  std::string data_;
  bool served_ = false;
};
}  // namespace

TEST(Chunked, StreamReadErrorIsNotMistakenForEof) {
  const Bytes key = random_bytes(32);
  {  // Neu coi loi doc la EOF, encrypt_stream se tao ra tep "hop le" nhung bi cut.
    FailingBuf buf(std::string(40, 'x'));
    std::istream in(&buf);
    std::ostringstream out;
    EXPECT_CRYPTO_ERROR(encrypt_stream(key, in, out, kCs), ErrorCode::InternalError);
  }
  {
    const Bytes enc = encrypt_buffer(key, random_bytes(40), kCs);
    FailingBuf buf(std::string(enc.begin(), enc.end()));
    std::istream in(&buf);
    std::ostringstream out;
    EXPECT_CRYPTO_ERROR(decrypt_stream(key, in, out), ErrorCode::InternalError);
  }
}
