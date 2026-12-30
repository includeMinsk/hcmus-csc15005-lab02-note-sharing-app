// src/internal.h - Tien ich noi bo, KHONG cong khai (khong nam trong include/).
#pragma once

#include <climits>
#include <memory>
#include <string>

#include <openssl/err.h>

#include "crypto/types.h"

namespace crypto::detail {

// Nem Error(code, msg + chi tiet loi OpenSSL neu co), roi xoa hang doi loi cua OpenSSL.
[[noreturn]] inline void fail_ossl(ErrorCode code, const std::string& msg) {
  unsigned long e = ERR_get_error();
  std::string full = msg;
  if (e != 0) {
    char buf[256];
    ERR_error_string_n(e, buf, sizeof(buf));
    full += ": ";
    full += buf;
  }
  ERR_clear_error();
  throw Error(code, full);
}

[[noreturn]] inline void fail(ErrorCode code, const std::string& msg) { throw Error(code, msg); }

inline void require_size(ByteView v, std::size_t n, const char* what) {
  if (v.size() != n) {
    fail(ErrorCode::InvalidArgument,
         std::string(what) + " must be " + std::to_string(n) + " bytes, got " +
             std::to_string(v.size()));
  }
}

inline void put_be32(Bytes& out, std::uint32_t v) {
  out.push_back(static_cast<std::uint8_t>(v >> 24));
  out.push_back(static_cast<std::uint8_t>(v >> 16));
  out.push_back(static_cast<std::uint8_t>(v >> 8));
  out.push_back(static_cast<std::uint8_t>(v));
}

inline std::uint32_t get_be32(const std::uint8_t* p) {
  return (std::uint32_t(p[0]) << 24) | (std::uint32_t(p[1]) << 16) |
         (std::uint32_t(p[2]) << 8) | std::uint32_t(p[3]);
}

// Giai ma GCM ghi thang vao `out` (do dai = ct.size() - 16), de ham goi tu chon
// Bytes hay SecureBytes. Sai tag -> Error(AuthFailed).
void aead_decrypt_raw(ByteView key, ByteView nonce, ByteView aad, ByteView ciphertext_and_tag,
                      std::uint8_t* out);

}  // namespace crypto::detail
