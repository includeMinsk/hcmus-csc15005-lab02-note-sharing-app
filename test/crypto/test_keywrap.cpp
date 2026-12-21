#include <gtest/gtest.h>

#include "test_util.h"

using namespace crypto;

TEST(KeyWrap, RoundTrip) {
  const SecureBytes kek = random_secure(32), uk = random_secure(32);
  const Bytes w = wrap_key(kek, uk, KeyPurpose::UserKeyByKek, "user-1");
  EXPECT_EQ(w.size(), 12u + 32u + 16u);
  const SecureBytes back = unwrap_key(kek, w, KeyPurpose::UserKeyByKek, "user-1");
  EXPECT_TRUE(constant_time_equal(back, uk));
}

TEST(KeyWrap, FreshNonceEachTime) {
  const SecureBytes kek = random_secure(32), nk = random_secure(32);
  EXPECT_NE(wrap_key(kek, nk, KeyPurpose::NoteKeyByUk, "n1"),
            wrap_key(kek, nk, KeyPurpose::NoteKeyByUk, "n1"));
}

TEST(KeyWrap, BoundToPurposeAndObject) {
  const SecureBytes uk = random_secure(32), nk = random_secure(32);
  const Bytes w = wrap_key(uk, nk, KeyPurpose::NoteKeyByUk, "note-1");
  // Dem khoa boc sang ghi chu khac / muc dich khac phai that bai.
  EXPECT_CRYPTO_ERROR(unwrap_key(uk, w, KeyPurpose::NoteKeyByUk, "note-2"), ErrorCode::AuthFailed);
  EXPECT_CRYPTO_ERROR(unwrap_key(uk, w, KeyPurpose::NoteKeyE2E, "note-1"), ErrorCode::AuthFailed);
  EXPECT_CRYPTO_ERROR(unwrap_key(uk, w, KeyPurpose::PrivateKeyByUk, "note-1"), ErrorCode::AuthFailed);
  EXPECT_CRYPTO_ERROR(unwrap_key(random_secure(32), w, KeyPurpose::NoteKeyByUk, "note-1"),
                      ErrorCode::AuthFailed);
}

TEST(KeyWrap, TamperAndMalformed) {
  const SecureBytes uk = random_secure(32), nk = random_secure(32);
  const Bytes w = wrap_key(uk, nk, KeyPurpose::NoteKeyByUk, "n");
  for (std::size_t i = 0; i < w.size(); ++i) {
    Bytes bad = w;
    bad[i] ^= 0x80;
    EXPECT_CRYPTO_ERROR(unwrap_key(uk, bad, KeyPurpose::NoteKeyByUk, "n"), ErrorCode::AuthFailed);
  }
  EXPECT_CRYPTO_ERROR(unwrap_key(uk, Bytes(20, 0), KeyPurpose::NoteKeyByUk, "n"), ErrorCode::MalformedData);
  EXPECT_CRYPTO_ERROR(wrap_key(uk, ByteView(), KeyPurpose::NoteKeyByUk, "n"), ErrorCode::InvalidArgument);
}

TEST(KeyWrap, PurposeLabelsAreStable) {  // nhan nam trong AAD: doi la hong du lieu cu
  EXPECT_EQ(purpose_label(KeyPurpose::UserKeyByKek), "uk");
  EXPECT_EQ(purpose_label(KeyPurpose::PrivateKeyByUk), "x25519");
  EXPECT_EQ(purpose_label(KeyPurpose::NoteKeyByUk), "nk");
  EXPECT_EQ(purpose_label(KeyPurpose::NoteKeyE2E), "nk-e2e");
}

// Luong D1 day du: gui NK qua X25519 + HKDF + keywrap
TEST(KeyWrap, E2eFlowWithX25519AndHkdf) {
  const X25519KeyPair recipient = x25519_generate();
  const SecureBytes nk = random_secure(32);

  // Nguoi gui
  X25519KeyPair eph = x25519_generate();
  Bytes salt = eph.public_key;
  salt.insert(salt.end(), recipient.public_key.begin(), recipient.public_key.end());
  SecureBytes shared = x25519_shared_secret(eph.private_key, recipient.public_key);
  SecureBytes session = hkdf_sha256(shared, salt, std::string_view("nk-e2e"));
  const Bytes packet = wrap_key(session, nk, KeyPurpose::NoteKeyE2E, "msg-1");
  shared.wipe();
  session.wipe();
  eph.private_key.wipe();
  EXPECT_TRUE(session.empty());

  // Nguoi nhan
  SecureBytes shared2 = x25519_shared_secret(recipient.private_key, eph.public_key);
  SecureBytes session2 = hkdf_sha256(shared2, salt, std::string_view("nk-e2e"));
  const SecureBytes got = unwrap_key(session2, packet, KeyPurpose::NoteKeyE2E, "msg-1");
  EXPECT_TRUE(constant_time_equal(got, nk));
}
