#include "crypto/toolchain.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>

namespace crypto {

const char* openssl_version() {
  return OpenSSL_version(OPENSSL_VERSION);
}

bool argon2id_available() {
  EVP_KDF* kdf = EVP_KDF_fetch(nullptr, "ARGON2ID", nullptr);
  if (kdf == nullptr) {
    return false;
  }
  EVP_KDF_free(kdf);
  return true;
}

}  // namespace crypto
