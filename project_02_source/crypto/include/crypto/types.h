// crypto/types.h - Kieu du lieu chung, cach bao loi, hang so.
// Quy uoc (G0 muc 8): thu vien chi cong khai cac kieu byte chuan duoi day.
// Khong header nao cua thu vien nay include <openssl/...>.
#pragma once

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace crypto {

using Bytes = std::vector<std::uint8_t>;

// ---- Hang so ----
inline constexpr std::size_t kKeySize = 32;           // AES-256, X25519, HKDF output mac dinh
inline constexpr std::size_t kAesGcmNonceSize = 12;
inline constexpr std::size_t kAesGcmTagSize = 16;
inline constexpr std::size_t kSaltSize = 16;
inline constexpr std::size_t kSha256Size = 32;
inline constexpr std::size_t kX25519KeySize = 32;

// Xoa vung nho, khong bi trinh bien dich loai bo (dung OPENSSL_cleanse).
void secure_wipe(void* p, std::size_t n) noexcept;

// ---- ByteView: xem khong so huu (C++17 chua co std::span) ----
class ByteView {
 public:
  ByteView() = default;
  ByteView(const std::uint8_t* d, std::size_t n) : data_(d), size_(n) {}
  ByteView(const Bytes& b) : data_(b.data()), size_(b.size()) {}  // NOLINT: implicit
  ByteView(std::string_view s)                                    // NOLINT: implicit
      : data_(reinterpret_cast<const std::uint8_t*>(s.data())), size_(s.size()) {}

  const std::uint8_t* data() const { return data_; }
  std::size_t size() const { return size_; }
  bool empty() const { return size_ == 0; }
  Bytes to_bytes() const { return Bytes(data_, data_ + size_); }

 private:
  const std::uint8_t* data_ = nullptr;
  std::size_t size_ = 0;
};

// ---- SecureBytes: bo nho nhay cam, tu xoa khi huy ----
// Dung cho: MK, auth_key, KEK, UK, NK, khoa rieng X25519, bi mat chung, khoa phien.
// Chi di chuyen (move), khong sao chep ngam. Muon sao chep phai goi clone().
class SecureBytes {
 public:
  SecureBytes() = default;
  explicit SecureBytes(std::size_t n) : buf_(n, 0) {}
  explicit SecureBytes(ByteView src) : buf_(src.data(), src.data() + src.size()) {}
  SecureBytes(const SecureBytes&) = delete;
  SecureBytes& operator=(const SecureBytes&) = delete;
  SecureBytes(SecureBytes&& o) noexcept : buf_(std::move(o.buf_)) { o.buf_.clear(); }
  SecureBytes& operator=(SecureBytes&& o) noexcept {
    if (this != &o) {
      wipe();
      buf_ = std::move(o.buf_);
      o.buf_.clear();
    }
    return *this;
  }
  ~SecureBytes() { wipe(); }

  std::uint8_t* data() { return buf_.data(); }
  const std::uint8_t* data() const { return buf_.data(); }
  std::size_t size() const { return buf_.size(); }
  bool empty() const { return buf_.empty(); }
  operator ByteView() const { return ByteView(buf_.data(), buf_.size()); }  // NOLINT
  SecureBytes clone() const { return SecureBytes(ByteView(*this)); }

  // Xoa noi dung roi giai phong. Goi som ngay sau khi dung xong (vd khoa phien D1).
  void wipe() noexcept {
    if (!buf_.empty()) secure_wipe(buf_.data(), buf_.size());
    buf_.clear();
  }

 private:
  Bytes buf_;
};

// ---- Bao loi thong nhat: nem crypto::Error ----
enum class ErrorCode {
  InvalidArgument,    // sai kich thuoc khoa, tham so ngoai khoang...
  RandomFailed,       // khong lay duoc so ngau nhien
  KdfFailed,          // Argon2id / HKDF loi
  AuthFailed,         // GCM tag sai: sai khoa, du lieu bi sua, bi cat/dao khoi, sai AAD
  MalformedData,      // header/dinh dang hong, base64 sai
  UnsupportedVersion, // phien ban dinh dang chua ho tro
  InternalError       // loi tu OpenSSL/libsodium
};

class Error : public std::runtime_error {
 public:
  Error(ErrorCode c, const std::string& msg) : std::runtime_error(msg), code_(c) {}
  ErrorCode code() const { return code_; }

 private:
  ErrorCode code_;
};

}  // namespace crypto
