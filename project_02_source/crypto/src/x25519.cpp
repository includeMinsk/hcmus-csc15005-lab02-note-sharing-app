// x25519.cpp - Trao doi khoa X25519 (D1).
#include <memory>

#include <openssl/evp.h>

#include "crypto/primitives.h"
#include "internal.h"

namespace crypto {
namespace {
using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using PctxPtr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

Bytes raw_public(EVP_PKEY* k) {
  Bytes pub(kX25519KeySize);
  std::size_t n = pub.size();
  if (EVP_PKEY_get_raw_public_key(k, pub.data(), &n) != 1 || n != kX25519KeySize) {
    detail::fail_ossl(ErrorCode::InternalError, "get X25519 public key failed");
  }
  return pub;
}

PkeyPtr load_private(ByteView priv) {
  detail::require_size(priv, kX25519KeySize, "X25519 private key");
  PkeyPtr k(EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, priv.data(), priv.size()),
            &EVP_PKEY_free);
  if (!k) detail::fail_ossl(ErrorCode::InvalidArgument, "invalid X25519 private key");
  return k;
}
}  // namespace

X25519KeyPair x25519_generate() {
  PkeyPtr k(EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519"), &EVP_PKEY_free);
  if (!k) detail::fail_ossl(ErrorCode::InternalError, "X25519 keygen failed");
  X25519KeyPair kp;
  kp.public_key = raw_public(k.get());
  kp.private_key = SecureBytes(kX25519KeySize);
  std::size_t n = kp.private_key.size();
  if (EVP_PKEY_get_raw_private_key(k.get(), kp.private_key.data(), &n) != 1 || n != kX25519KeySize) {
    detail::fail_ossl(ErrorCode::InternalError, "get X25519 private key failed");
  }
  return kp;
}

Bytes x25519_public_from_private(ByteView private_key) {
  PkeyPtr k = load_private(private_key);
  return raw_public(k.get());
}

SecureBytes x25519_shared_secret(ByteView my_private_key, ByteView peer_public_key) {
  PkeyPtr mine = load_private(my_private_key);
  detail::require_size(peer_public_key, kX25519KeySize, "X25519 public key");
  PkeyPtr peer(EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, peer_public_key.data(),
                                           peer_public_key.size()),
               &EVP_PKEY_free);
  if (!peer) detail::fail_ossl(ErrorCode::InvalidArgument, "invalid X25519 public key");

  PctxPtr ctx(EVP_PKEY_CTX_new(mine.get(), nullptr), &EVP_PKEY_CTX_free);
  if (!ctx || EVP_PKEY_derive_init(ctx.get()) != 1 ||
      EVP_PKEY_derive_set_peer(ctx.get(), peer.get()) != 1) {
    detail::fail_ossl(ErrorCode::InternalError, "X25519 derive init failed");
  }
  SecureBytes secret(kX25519KeySize);
  std::size_t n = secret.size();
  if (EVP_PKEY_derive(ctx.get(), secret.data(), &n) != 1 || n != kX25519KeySize) {
    // OpenSSL tu choi diem bac thap (ket qua toan 0).
    detail::fail_ossl(ErrorCode::InvalidArgument, "X25519 derive failed (low-order point?)");
  }
  std::uint8_t acc = 0;
  for (std::size_t i = 0; i < secret.size(); ++i) acc |= secret.data()[i];
  if (acc == 0) detail::fail(ErrorCode::InvalidArgument, "X25519 shared secret is all zero");
  return secret;
}

}  // namespace crypto
