// random.cpp - CSPRNG va SHA-256.
#include <openssl/evp.h>
#include <openssl/rand.h>

#include "crypto/primitives.h"
#include "internal.h"

namespace crypto {

Bytes random_bytes(std::size_t n) {
  if (n > static_cast<std::size_t>(INT_MAX)) {
    detail::fail(ErrorCode::InvalidArgument, "random size too large");
  }
  Bytes out(n);
  if (n > 0 && RAND_bytes(out.data(), static_cast<int>(n)) != 1) {
    detail::fail_ossl(ErrorCode::RandomFailed, "RAND_bytes failed");
  }
  return out;
}

SecureBytes random_secure(std::size_t n) {
  if (n > static_cast<std::size_t>(INT_MAX)) {
    detail::fail(ErrorCode::InvalidArgument, "random size too large");
  }
  SecureBytes out(n);
  if (n > 0 && RAND_bytes(out.data(), static_cast<int>(n)) != 1) {
    detail::fail_ossl(ErrorCode::RandomFailed, "RAND_bytes failed");
  }
  return out;
}

Bytes sha256(ByteView data) {
  Bytes out(kSha256Size);
  unsigned int len = 0;
  static const std::uint8_t kEmpty = 0;
  const std::uint8_t* p = data.empty() ? &kEmpty : data.data();
  if (EVP_Digest(p, data.size(), out.data(), &len, EVP_sha256(), nullptr) != 1 ||
      len != kSha256Size) {
    detail::fail_ossl(ErrorCode::InternalError, "SHA-256 failed");
  }
  return out;
}

}  // namespace crypto
