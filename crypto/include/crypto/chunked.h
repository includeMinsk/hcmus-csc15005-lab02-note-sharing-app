// crypto/chunked.h - Ma hoa ghi chu theo khoi bang AES-256-GCM (G0 muc 3).
//
// Dinh dang tep ma hoa:
//   [header 17 byte][khoi 0][khoi 1]...[khoi cuoi]
//   header = "NOTE"(4) | version(1)=1 | chunk_size u32 big-endian (4) | nonce_prefix(8)
//   moi khoi = ciphertext(<= chunk_size) || tag(16)
//   nonce khoi i = nonce_prefix(8) || i u32 big-endian(4)        (12 byte, khong lap)
//   AAD khoi i  = header(17) || i u32 big-endian(4) || last_flag(1: 0x00/0x01)
// Nho AAD, ke tan cong khong the cat bot khoi, dao thu tu hay ghep khoi tu tep khac.
// Quy tac: moi khoi khong-cuoi co dung chunk_size byte ro; khoi cuoi 0..chunk_size byte
// (tep rong = mot khoi cuoi rong). Tong so khoi toi da 2^32.
#pragma once

#include <array>
#include <iosfwd>

#include "crypto/types.h"

namespace crypto {

inline constexpr std::uint32_t kDefaultChunkSize = 64 * 1024;  // toi da 64 KiB (G0)
inline constexpr std::uint32_t kMaxChunkSize = 64 * 1024;
inline constexpr std::uint8_t kChunkFormatVersion = 1;

struct ChunkHeader {
  static constexpr std::size_t kSerializedSize = 17;
  std::uint8_t version = kChunkFormatVersion;
  std::uint32_t chunk_size = kDefaultChunkSize;
  std::array<std::uint8_t, 8> nonce_prefix{};

  Bytes serialize() const;
  // Sai magic/do dai -> MalformedData; version la -> UnsupportedVersion;
  // chunk_size = 0 hoac > kMaxChunkSize -> MalformedData.
  static ChunkHeader parse(ByteView bytes);
};

// Ma hoa tung khoi (dung khi can tu quan ly luong).
class ChunkEncryptor {
 public:
  explicit ChunkEncryptor(ByteView key, std::uint32_t chunk_size = kDefaultChunkSize);
  const Bytes& header_bytes() const { return header_bytes_; }  // ghi ra truoc tien
  // plaintext phai dung chunk_size neu !is_last. Sau is_last=true khong goi them.
  Bytes encrypt_chunk(ByteView plaintext, bool is_last);

 private:
  SecureBytes key_;
  ChunkHeader header_;
  Bytes header_bytes_;
  std::uint32_t index_ = 0;
  bool finished_ = false;
};

class ChunkDecryptor {
 public:
  ChunkDecryptor(ByteView key, ByteView header_bytes);
  const ChunkHeader& header() const { return header_; }
  // ciphertext_and_tag co do dai <= chunk_size + 16. Sai khoa/bi sua/sai co is_last -> AuthFailed.
  Bytes decrypt_chunk(ByteView ciphertext_and_tag, bool is_last);

 private:
  SecureBytes key_;
  ChunkHeader header_;
  Bytes header_bytes_;
  std::uint32_t index_ = 0;
  bool finished_ = false;
};

// Ham tien loi cho luong (B3 dung truc tiep). Khong doc ca tep vao RAM.
void encrypt_stream(ByteView key, std::istream& in, std::ostream& out,
                    std::uint32_t chunk_size = kDefaultChunkSize);
// Tu phat hien khoi cuoi bang cach doc truoc. Tep bi cat -> AuthFailed.
void decrypt_stream(ByteView key, std::istream& in, std::ostream& out);

// Cho du lieu nho nam trong bo nho.
Bytes encrypt_buffer(ByteView key, ByteView plaintext,
                     std::uint32_t chunk_size = kDefaultChunkSize);
Bytes decrypt_buffer(ByteView key, ByteView encrypted);

}  // namespace crypto
