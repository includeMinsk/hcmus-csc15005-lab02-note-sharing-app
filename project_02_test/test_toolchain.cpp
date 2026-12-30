#include <gtest/gtest.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>

#include <cstring>
#include <string>

#include "crypto/toolchain.h"

// Phep thu chinh cua A0: OpenSSL dang link phai >= 3.2 va ho tro Argon2id.
TEST(Toolchain, OpenSslVersionAtLeast3_2) {
  const unsigned long v = OpenSSL_version_num();
  // 0x30200000L = 3.2.0
  EXPECT_GE(v, 0x30200000UL) << "OpenSSL: " << crypto::openssl_version();
}

TEST(Toolchain, Argon2idAvailable) {
  EXPECT_TRUE(crypto::argon2id_available());
}

// Chay that mot lan Argon2id de chac tham so duoc chap nhan.
TEST(Toolchain, Argon2idDerivesKey) {
  EVP_KDF* kdf = EVP_KDF_fetch(nullptr, "ARGON2ID", nullptr);
  ASSERT_NE(kdf, nullptr);
  EVP_KDF_CTX* ctx = EVP_KDF_CTX_new(kdf);
  ASSERT_NE(ctx, nullptr);

  const char* password = "correct horse battery staple";
  unsigned char salt[16];
  std::memset(salt, 0x42, sizeof(salt));
  unsigned char out[32] = {0};
  uint32_t iter = 3, lanes = 1, threads = 1, memcost = 64 * 1024;  // 64 MiB

  OSSL_PARAM params[] = {
      OSSL_PARAM_construct_octet_string("pass", const_cast<char*>(password),
                                        std::strlen(password)),
      OSSL_PARAM_construct_octet_string("salt", salt, sizeof(salt)),
      OSSL_PARAM_construct_uint32("iter", &iter),
      OSSL_PARAM_construct_uint32("lanes", &lanes),
      OSSL_PARAM_construct_uint32("threads", &threads),
      OSSL_PARAM_construct_uint32("memcost", &memcost),
      OSSL_PARAM_construct_end()};

  EXPECT_EQ(EVP_KDF_derive(ctx, out, sizeof(out), params), 1);

  bool all_zero = true;
  for (unsigned char b : out) {
    if (b != 0) all_zero = false;
  }
  EXPECT_FALSE(all_zero);

  EVP_KDF_CTX_free(ctx);
  EVP_KDF_free(kdf);
}
