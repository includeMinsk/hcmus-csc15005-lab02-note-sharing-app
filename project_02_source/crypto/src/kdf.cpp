// kdf.cpp - Argon2id va HKDF-SHA256 qua EVP_KDF cua OpenSSL.
// Argon2id yeu cau OpenSSL >= 3.2.
#include <memory>
#include <vector>

#include <openssl/core_names.h>
#include <openssl/kdf.h>
#include <openssl/params.h>

#include "crypto/primitives.h"
#include "internal.h"

namespace crypto {
namespace {

using KdfPtr = std::unique_ptr<EVP_KDF, decltype(&EVP_KDF_free)>;
using KdfCtxPtr = std::unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)>;

// OpenSSL doi con tro khong-const; chi doc, khong ghi.
OSSL_PARAM octets(const char* name, ByteView v) {
  static const std::uint8_t kZero = 0;  // tranh con tro null khi rong
  void* p = const_cast<std::uint8_t*>(v.empty() ? &kZero : v.data());
  return OSSL_PARAM_construct_octet_string(name, p, v.size());
}

}  // namespace

SecureBytes argon2id(ByteView password, ByteView salt, const Argon2Params& params,
                     std::size_t out_len, ByteView secret) {
  using detail::fail;
  if (salt.size() < kSaltSize) fail(ErrorCode::InvalidArgument, "Argon2id salt must be >= 16 bytes");
  if (out_len < 4 || out_len > 1024) fail(ErrorCode::InvalidArgument, "Argon2id output length out of range");
  if (params.iterations < 1 || params.parallelism < 1 ||
      params.memory_kib < 8u * params.parallelism) {
    fail(ErrorCode::InvalidArgument, "invalid Argon2id parameters");
  }

  KdfPtr kdf(EVP_KDF_fetch(nullptr, "ARGON2ID", nullptr), &EVP_KDF_free);
  if (!kdf) {
    detail::fail_ossl(ErrorCode::KdfFailed, "Argon2id unavailable (OpenSSL >= 3.2 required)");
  }
  KdfCtxPtr ctx(EVP_KDF_CTX_new(kdf.get()), &EVP_KDF_CTX_free);
  if (!ctx) detail::fail_ossl(ErrorCode::InternalError, "EVP_KDF_CTX_new failed");

  std::uint32_t iter = params.iterations;
  std::uint32_t lanes = params.parallelism;
  std::uint32_t threads = 1;
  std::uint32_t memcost = params.memory_kib;

  std::vector<OSSL_PARAM> ps;
  ps.push_back(octets(OSSL_KDF_PARAM_PASSWORD, password));
  ps.push_back(octets(OSSL_KDF_PARAM_SALT, salt));
  if (!secret.empty()) ps.push_back(octets(OSSL_KDF_PARAM_SECRET, secret));
  ps.push_back(OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &iter));
  ps.push_back(OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes));
  ps.push_back(OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_THREADS, &threads));
  ps.push_back(OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &memcost));
  ps.push_back(OSSL_PARAM_construct_end());

  SecureBytes out(out_len);
  if (EVP_KDF_derive(ctx.get(), out.data(), out.size(), ps.data()) != 1) {
    detail::fail_ossl(ErrorCode::KdfFailed, "Argon2id derive failed");
  }
  return out;
}

SecureBytes hkdf_sha256(ByteView ikm, ByteView salt, ByteView info, std::size_t out_len) {
  using detail::fail;
  if (ikm.empty()) fail(ErrorCode::InvalidArgument, "HKDF input key material is empty");
  if (out_len < 1 || out_len > 255 * kSha256Size) {
    fail(ErrorCode::InvalidArgument, "HKDF output length out of range");
  }

  KdfPtr kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr), &EVP_KDF_free);
  if (!kdf) detail::fail_ossl(ErrorCode::KdfFailed, "HKDF unavailable");
  KdfCtxPtr ctx(EVP_KDF_CTX_new(kdf.get()), &EVP_KDF_CTX_free);
  if (!ctx) detail::fail_ossl(ErrorCode::InternalError, "EVP_KDF_CTX_new failed");

  char digest[] = "SHA256";
  std::vector<OSSL_PARAM> ps;
  ps.push_back(OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0));
  ps.push_back(octets(OSSL_KDF_PARAM_KEY, ikm));
  if (!salt.empty()) ps.push_back(octets(OSSL_KDF_PARAM_SALT, salt));
  if (!info.empty()) ps.push_back(octets(OSSL_KDF_PARAM_INFO, info));
  ps.push_back(OSSL_PARAM_construct_end());

  SecureBytes out(out_len);
  if (EVP_KDF_derive(ctx.get(), out.data(), out.size(), ps.data()) != 1) {
    detail::fail_ossl(ErrorCode::KdfFailed, "HKDF derive failed");
  }
  return out;
}

}  // namespace crypto
