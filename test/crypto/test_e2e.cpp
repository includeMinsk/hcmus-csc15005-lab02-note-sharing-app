#include <gtest/gtest.h>

#include <cctype>
#include <set>
#include <string>

#include "test_util.h"

using namespace crypto;

TEST(E2eConstantsAndId, ProtocolConstantsMatchG0V2) {
  EXPECT_EQ(kE2eHkdfInfo, "NoteShare/e2e/v1");
  EXPECT_EQ(kE2eHkdfInfo.size(), 16u);
  EXPECT_EQ(kE2eSaltSize, 64u);
  EXPECT_EQ(kE2eWrappedKeySize, 60u);
  EXPECT_EQ(kE2eMsgIdRawSize, 16u);
  EXPECT_EQ(kE2eMsgIdLength, 22u);
  EXPECT_EQ(kE2ePublicKeyB64Length, 43u);
  EXPECT_EQ(kE2eWrappedKeyB64Length, 80u);
}

TEST(E2eConstantsAndId, GeneratedMsgIdsAreCanonicalAndUnique) {
  std::set<std::string> seen;
  for (int i = 0; i < 100; ++i) {
    const std::string id = new_e2e_msg_id();
    EXPECT_EQ(id.size(), kE2eMsgIdLength);
    EXPECT_TRUE(is_valid_e2e_msg_id(id)) << id;
    EXPECT_TRUE(seen.insert(id).second);
  }
}

TEST(E2eConstantsAndId, RejectsInvalidMsgIds) {
  const std::string ok = new_e2e_msg_id();
  EXPECT_FALSE(is_valid_e2e_msg_id(""));
  EXPECT_FALSE(is_valid_e2e_msg_id(ok.substr(0, 21)));
  EXPECT_FALSE(is_valid_e2e_msg_id(ok + "A"));
  EXPECT_FALSE(is_valid_e2e_msg_id(ok.substr(0, 21) + "="));
  EXPECT_FALSE(is_valid_e2e_msg_id(ok.substr(0, 21) + "+"));
  EXPECT_FALSE(is_valid_e2e_msg_id("../aaaaaaaaaaaaaaaaaaa"));
  // 16 byte base64url thi 2 bit cuoi cua ky tu thu 22 phai bang 0 (chi A, Q, g, w hop le)
  EXPECT_FALSE(is_valid_e2e_msg_id(std::string(21, 'A') + "B"));
  EXPECT_TRUE(is_valid_e2e_msg_id(std::string(22, 'A')));
}

TEST(E2eSessionKey, MatchesRfc7748PlusHkdfSpecification) {
  // Vector RFC 7748: eph = Alice, recipient = Bob
  const Bytes eph_priv = from_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
  const Bytes eph_pub = from_hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
  const Bytes bob_priv = from_hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
  const Bytes bob_pub = from_hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
  const Bytes expected_shared =
      from_hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

  const Bytes salt = make_e2e_hkdf_salt(eph_pub, bob_pub);
  ASSERT_EQ(salt.size(), 64u);
  EXPECT_EQ(Bytes(salt.begin(), salt.begin() + 32), eph_pub);
  EXPECT_EQ(Bytes(salt.begin() + 32, salt.end()), bob_pub);

  const SecureBytes expected_session = hkdf_sha256(expected_shared, salt, kE2eHkdfInfo, kKeySize);
  SecureBytes sender_session = derive_e2e_session_key(eph_priv, bob_pub, eph_pub, bob_pub);
  SecureBytes recipient_session = derive_e2e_session_key(bob_priv, eph_pub, eph_pub, bob_pub);

  EXPECT_EQ(sender_session.size(), kKeySize);
  EXPECT_TRUE(constant_time_equal(sender_session, expected_session));
  EXPECT_TRUE(constant_time_equal(recipient_session, expected_session));

  // Huy khoa phien sau khi dung
  sender_session.wipe();
  recipient_session.wipe();
  EXPECT_TRUE(sender_session.empty());
  EXPECT_TRUE(recipient_session.empty());
}

TEST(E2eSessionKey, UniquePerEphemeralAndSensitiveToSaltOrder) {
  const X25519KeyPair recipient = x25519_generate();
  const X25519KeyPair eph1 = x25519_generate();
  const X25519KeyPair eph2 = x25519_generate();

  const SecureBytes sk1 =
      derive_e2e_session_key(eph1.private_key, recipient.public_key, eph1.public_key,
                             recipient.public_key);
  const SecureBytes sk2 =
      derive_e2e_session_key(eph2.private_key, recipient.public_key, eph2.public_key,
                             recipient.public_key);
  EXPECT_FALSE(constant_time_equal(sk1, sk2));

  // Dao thu tu salt (recipient_pk || eph_pk) phai ra khoa phien khac
  const SecureBytes swapped_salt_sk =
      derive_e2e_session_key(eph1.private_key, recipient.public_key, recipient.public_key,
                             eph1.public_key);
  EXPECT_FALSE(constant_time_equal(sk1, swapped_salt_sk));
}

TEST(E2eSessionKey, RejectsLowOrderAndBadKeySizes) {
  const X25519KeyPair a = x25519_generate();
  const X25519KeyPair b = x25519_generate();
  const Bytes zero32(32, 0);

  // Khoa cong khai diem bac thap (toan 0) -> bi tu choi
  EXPECT_CRYPTO_ERROR(derive_e2e_session_key(a.private_key, zero32, a.public_key, zero32),
                      ErrorCode::InvalidArgument);
  // Sai kich thuoc khoa
  EXPECT_CRYPTO_ERROR(make_e2e_hkdf_salt(Bytes(31, 1), b.public_key), ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(make_e2e_hkdf_salt(a.public_key, Bytes(33, 1)), ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(
      derive_e2e_session_key(Bytes(16, 1), b.public_key, a.public_key, b.public_key),
      ErrorCode::InvalidArgument);
}

TEST(E2eSealOpen, FullNoteEncryptionAndE2eKeyTransferRoundTrip) {
  const X25519KeyPair bob = x25519_generate();
  const SecureBytes nk = random_secure(kKeySize);
  const Bytes note_plain = bytes_of("Noi dung ghi chu mat duoc chia se dau-cuoi cho Bob.");
  const Bytes encrypted_blob = encrypt_buffer(nk, note_plain);

  // Alice dong goi NK gui cho Bob
  const E2eEnvelope env = e2e_seal_note_key(nk, bob.public_key);
  EXPECT_TRUE(is_valid_e2e_msg_id(env.msg_id));
  EXPECT_EQ(env.eph_pk.size(), kX25519KeySize);
  EXPECT_EQ(env.wrapped_nk.size(), kE2eWrappedKeySize);

  // Bob mo goi lay NK va giai ma ghi chu
  SecureBytes bob_nk = e2e_open_note_key(bob.private_key, env);
  EXPECT_TRUE(constant_time_equal(bob_nk, nk));
  EXPECT_EQ(decrypt_buffer(bob_nk, encrypted_blob), note_plain);
  bob_nk.wipe();
  EXPECT_TRUE(bob_nk.empty());
}

TEST(E2eSealOpen, ExplicitMsgIdAndFreshSessionEveryShare) {
  const X25519KeyPair bob = x25519_generate();
  const SecureBytes nk = random_secure(kKeySize);
  const std::string id1 = new_e2e_msg_id();
  const std::string id2 = new_e2e_msg_id();

  const E2eEnvelope env1 = e2e_seal_note_key(nk, bob.public_key, id1);
  const E2eEnvelope env2 = e2e_seal_note_key(nk, bob.public_key, id2);

  EXPECT_EQ(env1.msg_id, id1);
  EXPECT_EQ(env2.msg_id, id2);
  // Cung NK va cung nguoi nhan nhung moi lan gui sinh cap khoa tam & khoa phien moi
  EXPECT_NE(env1.eph_pk, env2.eph_pk);
  EXPECT_NE(env1.wrapped_nk, env2.wrapped_nk);

  EXPECT_TRUE(constant_time_equal(e2e_open_note_key(bob.private_key, env1), nk));
  EXPECT_TRUE(constant_time_equal(e2e_open_note_key(bob.private_key, env2), nk));
}

TEST(E2eSealOpen, ThirdPartyAndTamperedPacketsFail) {
  const X25519KeyPair bob = x25519_generate();
  const X25519KeyPair charlie = x25519_generate();
  const SecureBytes nk = random_secure(kKeySize);
  const E2eEnvelope env = e2e_seal_note_key(nk, bob.public_key);

  // Nguoi thu ba (Charlie) khong the mo goi cua Bob
  EXPECT_CRYPTO_ERROR(e2e_open_note_key(charlie.private_key, env), ErrorCode::AuthFailed);

  // Server trao sang msg_id khac -> sai AAD -> AuthFailed
  EXPECT_CRYPTO_ERROR(
      e2e_open_note_key(bob.private_key, env.eph_pk, env.wrapped_nk, new_e2e_msg_id()),
      ErrorCode::AuthFailed);

  // Server trao eph_pk cua phien khac -> sai khoa phien -> AuthFailed
  const X25519KeyPair fake_eph = x25519_generate();
  EXPECT_CRYPTO_ERROR(
      e2e_open_note_key(bob.private_key, fake_eph.public_key, env.wrapped_nk, env.msg_id),
      ErrorCode::AuthFailed);

  // Server lat bat ky byte nao trong wrapped_nk (nonce, ciphertext hoac GCM tag)
  for (std::size_t i = 0; i < env.wrapped_nk.size(); ++i) {
    Bytes tampered = env.wrapped_nk;
    tampered[i] ^= 0x01;
    EXPECT_CRYPTO_ERROR(e2e_open_note_key(bob.private_key, env.eph_pk, tampered, env.msg_id),
                        ErrorCode::AuthFailed);
  }
}

TEST(E2eSealOpen, RejectsInvalidArgumentsAndMalformedWrappedKey) {
  const X25519KeyPair bob = x25519_generate();
  const SecureBytes nk = random_secure(kKeySize);
  const E2eEnvelope env = e2e_seal_note_key(nk, bob.public_key);

  // Phia gui: sai NK, sai PK, diem bac thap, sai msg_id
  EXPECT_CRYPTO_ERROR(e2e_seal_note_key(Bytes(16, 1), bob.public_key), ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(e2e_seal_note_key(nk, Bytes(31, 1)), ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(e2e_seal_note_key(nk, Bytes(32, 0)), ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(e2e_seal_note_key(nk, bob.public_key, "bad-msg-id"),
                      ErrorCode::InvalidArgument);

  // Phia nhan: sai SK, sai eph_pk, diem bac thap, sai msg_id, sai do dai wrapped_nk
  EXPECT_CRYPTO_ERROR(
      e2e_open_note_key(Bytes(16, 1), env.eph_pk, env.wrapped_nk, env.msg_id),
      ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(
      e2e_open_note_key(bob.private_key, Bytes(31, 1), env.wrapped_nk, env.msg_id),
      ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(
      e2e_open_note_key(bob.private_key, Bytes(32, 0), env.wrapped_nk, env.msg_id),
      ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(
      e2e_open_note_key(bob.private_key, env.eph_pk, env.wrapped_nk, "bad-msg-id"),
      ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(
      e2e_open_note_key(bob.private_key, env.eph_pk, Bytes(59, 0), env.msg_id),
      ErrorCode::MalformedData);
  EXPECT_CRYPTO_ERROR(
      e2e_open_note_key(bob.private_key, env.eph_pk, Bytes(61, 0), env.msg_id),
      ErrorCode::MalformedData);
}

TEST(E2eWireFormat, RoundTripAndCanonicalValidation) {
  const X25519KeyPair bob = x25519_generate();
  const SecureBytes nk = random_secure(kKeySize);
  const E2eEnvelope env = e2e_seal_note_key(nk, bob.public_key);

  const E2eWirePackage wire = e2e_to_wire(env);
  EXPECT_EQ(wire.msg_id.size(), kE2eMsgIdLength);
  EXPECT_EQ(wire.eph_pk.size(), kE2ePublicKeyB64Length);
  EXPECT_EQ(wire.wrapped_nk.size(), kE2eWrappedKeyB64Length);

  const E2eEnvelope parsed = e2e_from_wire(wire);
  EXPECT_EQ(parsed.msg_id, env.msg_id);
  EXPECT_EQ(parsed.eph_pk, env.eph_pk);
  EXPECT_EQ(parsed.wrapped_nk, env.wrapped_nk);
  EXPECT_TRUE(constant_time_equal(e2e_open_note_key(bob.private_key, parsed), nk));

  // Goi wire bi hong dinh dang
  E2eWirePackage bad = wire;
  bad.msg_id = "invalid";
  EXPECT_CRYPTO_ERROR(e2e_from_wire(bad), ErrorCode::MalformedData);

  bad = wire;
  bad.eph_pk.pop_back();
  EXPECT_CRYPTO_ERROR(e2e_from_wire(bad), ErrorCode::MalformedData);

  bad = wire;
  bad.wrapped_nk.back() = '=';
  EXPECT_CRYPTO_ERROR(e2e_from_wire(bad), ErrorCode::MalformedData);
}

TEST(E2eFingerprint, AcceptsFormattedMatchesAndDetectsMitm) {
  const X25519KeyPair bob = x25519_generate();
  const X25519KeyPair mitm = x25519_generate();
  const std::string fp = fingerprint(bob.public_key);

  // Dinh dang mac dinh ("ab12 cd34 ...")
  EXPECT_TRUE(verify_fingerprint(bob.public_key, fp));

  // Chu hoa va dau ':' hoac lien nhau khong khoang trang
  std::string upper_colon;
  std::string compact;
  for (char c : fp) {
    if (c == ' ') {
      upper_colon.push_back(':');
    } else {
      upper_colon.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
      compact.push_back(c);
    }
  }
  EXPECT_TRUE(verify_fingerprint(bob.public_key, upper_colon));
  EXPECT_TRUE(verify_fingerprint(bob.public_key, compact));

  // Phat hien khoa MITM khac
  EXPECT_FALSE(verify_fingerprint(mitm.public_key, fp));

  // Sai dinh dang chuoi fingerprint
  EXPECT_FALSE(verify_fingerprint(bob.public_key, ""));
  EXPECT_FALSE(verify_fingerprint(bob.public_key, compact.substr(0, 62)));
  EXPECT_FALSE(verify_fingerprint(bob.public_key, compact + "00"));
  EXPECT_FALSE(verify_fingerprint(bob.public_key, compact.substr(0, 1) + " " + compact.substr(1)));
  EXPECT_FALSE(verify_fingerprint(bob.public_key, std::string(64, 'z')));

  // Sai kich thuoc public_key (vd truyen nham base64url) -> InvalidArgument
  EXPECT_CRYPTO_ERROR(verify_fingerprint(Bytes(31, 1), fp), ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(verify_fingerprint(bytes_of(base64url_encode(bob.public_key)), fp),
                      ErrorCode::InvalidArgument);
}
