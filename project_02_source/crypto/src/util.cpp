// util.cpp - secure_wipe, so sanh hang thoi gian, hex, base64url, fingerprint.
#include <openssl/crypto.h>

#include "crypto/primitives.h"
#include "internal.h"

namespace crypto {

void secure_wipe(void* p, std::size_t n) noexcept {
  if (p != nullptr && n > 0) OPENSSL_cleanse(p, n);
}

bool constant_time_equal(ByteView a, ByteView b) {
  if (a.size() != b.size()) return false;
  if (a.empty()) return true;
  return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

std::string hex_encode(ByteView data) {
  static const char* kHex = "0123456789abcdef";
  std::string s;
  s.reserve(data.size() * 2);
  for (std::size_t i = 0; i < data.size(); ++i) {
    s.push_back(kHex[data.data()[i] >> 4]);
    s.push_back(kHex[data.data()[i] & 0x0F]);
  }
  return s;
}

std::string fingerprint(ByteView public_key) {
  detail::require_size(public_key, kX25519KeySize, "fingerprint input (raw X25519 public key)");
  const std::string hex = hex_encode(sha256(public_key));
  std::string out;
  out.reserve(hex.size() + hex.size() / 4);
  for (std::size_t i = 0; i < hex.size(); i += 4) {
    if (i != 0) out.push_back(' ');
    out.append(hex, i, 4);
  }
  return out;
}

static const char kB64Url[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

std::string base64url_encode(ByteView data) {
  std::string out;
  out.reserve((data.size() + 2) / 3 * 4);
  const std::uint8_t* d = data.data();
  std::size_t i = 0;
  for (; i + 3 <= data.size(); i += 3) {
    std::uint32_t v = (std::uint32_t(d[i]) << 16) | (std::uint32_t(d[i + 1]) << 8) | d[i + 2];
    out.push_back(kB64Url[(v >> 18) & 63]);
    out.push_back(kB64Url[(v >> 12) & 63]);
    out.push_back(kB64Url[(v >> 6) & 63]);
    out.push_back(kB64Url[v & 63]);
  }
  const std::size_t rem = data.size() - i;
  if (rem == 1) {
    std::uint32_t v = std::uint32_t(d[i]) << 16;
    out.push_back(kB64Url[(v >> 18) & 63]);
    out.push_back(kB64Url[(v >> 12) & 63]);
  } else if (rem == 2) {
    std::uint32_t v = (std::uint32_t(d[i]) << 16) | (std::uint32_t(d[i + 1]) << 8);
    out.push_back(kB64Url[(v >> 18) & 63]);
    out.push_back(kB64Url[(v >> 12) & 63]);
    out.push_back(kB64Url[(v >> 6) & 63]);
  }
  return out;
}

Bytes base64url_decode(std::string_view text) {
  auto val = [](char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
  };
  if (text.size() % 4 == 1) detail::fail(ErrorCode::MalformedData, "invalid base64url length");
  Bytes out;
  out.reserve(text.size() / 4 * 3 + 2);
  std::uint32_t acc = 0;
  int bits = 0;
  for (char c : text) {
    const int v = val(c);  // '=' va moi ky tu khac deu bi tu choi
    if (v < 0) detail::fail(ErrorCode::MalformedData, "invalid base64url character");
    acc = (acc << 6) | static_cast<std::uint32_t>(v);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<std::uint8_t>((acc >> bits) & 0xFF));
    }
  }
  // Cac bit thua cuoi phai bang 0 (bieu dien chuan duy nhat).
  if (bits > 0 && (acc & ((1u << bits) - 1)) != 0) {
    detail::fail(ErrorCode::MalformedData, "non-canonical base64url");
  }
  return out;
}

}  // namespace crypto
