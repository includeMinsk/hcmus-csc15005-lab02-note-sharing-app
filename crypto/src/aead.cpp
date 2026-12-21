// aead.cpp - AES-256-GCM, seal/open.
#include <memory>

#include <openssl/evp.h>

#include "crypto/primitives.h"
#include "internal.h"

namespace crypto {
namespace {
using CtxPtr = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

void check_len(std::size_t n, const char* what) {
  if (n > static_cast<std::size_t>(INT_MAX)) {
    detail::fail(ErrorCode::InvalidArgument, std::string(what) + " too large for one-shot AEAD");
  }
}
}  // namespace

namespace detail {

static void aead_decrypt_impl(ByteView key, ByteView nonce, ByteView aad, ByteView ct,
                              std::uint8_t* out) {
  require_size(key, kKeySize, "AES-256-GCM key");
  require_size(nonce, kAesGcmNonceSize, "AES-GCM nonce");
  if (ct.size() < kAesGcmTagSize) fail(ErrorCode::MalformedData, "ciphertext shorter than GCM tag");
  const std::size_t pt_len = ct.size() - kAesGcmTagSize;
  check_len(pt_len, "ciphertext");
  check_len(aad.size(), "aad");

  CtxPtr ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
  if (!ctx) fail_ossl(ErrorCode::InternalError, "EVP_CIPHER_CTX_new failed");
  int len = 0;
  if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
      EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN, kAesGcmNonceSize, nullptr) != 1 ||
      EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()) != 1) {
    fail_ossl(ErrorCode::InternalError, "AES-GCM decrypt init failed");
  }
  if (aad.size() > 0 &&
      EVP_DecryptUpdate(ctx.get(), nullptr, &len, aad.data(), static_cast<int>(aad.size())) != 1) {
    fail_ossl(ErrorCode::InternalError, "AES-GCM aad failed");
  }
  if (pt_len > 0 &&
      EVP_DecryptUpdate(ctx.get(), out, &len, ct.data(), static_cast<int>(pt_len)) != 1) {
    fail_ossl(ErrorCode::InternalError, "AES-GCM decrypt failed");
  }
  if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG, kAesGcmTagSize,
                          const_cast<std::uint8_t*>(ct.data() + pt_len)) != 1) {
    fail_ossl(ErrorCode::InternalError, "AES-GCM set tag failed");
  }
  std::uint8_t tmp[16];
  if (EVP_DecryptFinal_ex(ctx.get(), tmp, &len) <= 0) {
    ERR_clear_error();
    fail(ErrorCode::AuthFailed, "authentication failed (wrong key, wrong aad, or data modified)");
  }
}

// Neu bat ky buoc nao that bai (dac biet sai tag), xoa ban ro chua duoc xac thuc
// ma EVP_DecryptUpdate da ghi vao `out` truoc khi ne loi.
void aead_decrypt_raw(ByteView key, ByteView nonce, ByteView aad, ByteView ct,
                      std::uint8_t* out) {
  try {
    aead_decrypt_impl(key, nonce, aad, ct, out);
  } catch (...) {
    if (ct.size() > kAesGcmTagSize) secure_wipe(out, ct.size() - kAesGcmTagSize);
    throw;
  }
}

}  // namespace detail

Bytes aead_encrypt(ByteView key, ByteView nonce, ByteView aad, ByteView plaintext) {
  using namespace detail;
  require_size(key, kKeySize, "AES-256-GCM key");
  require_size(nonce, kAesGcmNonceSize, "AES-GCM nonce");
  check_len(plaintext.size(), "plaintext");
  check_len(aad.size(), "aad");

  CtxPtr ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
  if (!ctx) fail_ossl(ErrorCode::InternalError, "EVP_CIPHER_CTX_new failed");
  Bytes out(plaintext.size() + kAesGcmTagSize);
  int len = 0;
  if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
      EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN, kAesGcmNonceSize, nullptr) != 1 ||
      EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()) != 1) {
    fail_ossl(ErrorCode::InternalError, "AES-GCM encrypt init failed");
  }
  if (aad.size() > 0 &&
      EVP_EncryptUpdate(ctx.get(), nullptr, &len, aad.data(), static_cast<int>(aad.size())) != 1) {
    fail_ossl(ErrorCode::InternalError, "AES-GCM aad failed");
  }
  if (plaintext.size() > 0 &&
      EVP_EncryptUpdate(ctx.get(), out.data(), &len, plaintext.data(),
                        static_cast<int>(plaintext.size())) != 1) {
    fail_ossl(ErrorCode::InternalError, "AES-GCM encrypt failed");
  }
  std::uint8_t tmp[16];
  if (EVP_EncryptFinal_ex(ctx.get(), tmp, &len) != 1 ||
      EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_GET_TAG, kAesGcmTagSize,
                          out.data() + plaintext.size()) != 1) {
    fail_ossl(ErrorCode::InternalError, "AES-GCM finalize failed");
  }
  return out;
}

Bytes aead_decrypt(ByteView key, ByteView nonce, ByteView aad, ByteView ct) {
  if (ct.size() < kAesGcmTagSize) detail::fail(ErrorCode::MalformedData, "ciphertext shorter than GCM tag");
  Bytes out(ct.size() - kAesGcmTagSize);
  detail::aead_decrypt_raw(key, nonce, aad, ct, out.data());
  return out;
}

Bytes seal(ByteView key, ByteView aad, ByteView plaintext) {
  const Bytes nonce = random_bytes(kAesGcmNonceSize);
  Bytes ct = aead_encrypt(key, nonce, aad, plaintext);
  Bytes out;
  out.reserve(nonce.size() + ct.size());
  out.insert(out.end(), nonce.begin(), nonce.end());
  out.insert(out.end(), ct.begin(), ct.end());
  return out;
}

namespace {
void split_sealed(ByteView sealed, ByteView& nonce, ByteView& ct) {
  if (sealed.size() < kAesGcmNonceSize + kAesGcmTagSize) {
    detail::fail(ErrorCode::MalformedData, "sealed data too short");
  }
  nonce = ByteView(sealed.data(), kAesGcmNonceSize);
  ct = ByteView(sealed.data() + kAesGcmNonceSize, sealed.size() - kAesGcmNonceSize);
}
}  // namespace

SecureBytes open_secure(ByteView key, ByteView aad, ByteView sealed) {
  ByteView nonce, ct;
  split_sealed(sealed, nonce, ct);
  SecureBytes out(ct.size() - kAesGcmTagSize);
  detail::aead_decrypt_raw(key, nonce, aad, ct, out.data());
  return out;
}

Bytes open(ByteView key, ByteView aad, ByteView sealed) {
  ByteView nonce, ct;
  split_sealed(sealed, nonce, ct);
  return aead_decrypt(key, nonce, aad, ct);
}

}  // namespace crypto
