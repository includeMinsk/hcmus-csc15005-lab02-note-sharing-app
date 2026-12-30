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

TEST(E2eSessionKey, InteroperatesWithRfc7748PlusHkdfSpecification) {
  // Vector RFC 7748: khoa tam = Alice, nguoi nhan = Bob.
  // Tu dong goi thu cong theo dung cong thuc G0-chot-quyet-dinh-v2 muc 3 roi mo bang
  // e2e_open_note_key de xac minh thu tu salt (eph_pk || recipient_pk) va kE2eHkdfInfo.
  const Bytes eph_pub = from_hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
  const Bytes bob_priv = from_hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
  const Bytes bob_pub = from_hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
  const Bytes expected_shared =
      from_hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

  Bytes salt = eph_pub;
  salt.insert(salt.end(), bob_pub.begin(), bob_pub.end());
  ASSERT_EQ(salt.size(), kE2eSaltSize);

  const std::string msg_id = new_e2e_msg_id();
  const SecureBytes nk = random_secure(kKeySize);
  SecureBytes session = hkdf_sha256(expected_shared, salt, kE2eHkdfInfo, kKeySize);
  const Bytes wrapped = wrap_key(session, nk, KeyPurpose::NoteKeyE2E, msg_id);
  session.wipe();
  EXPECT_TRUE(session.empty());

  const SecureBytes opened = e2e_open_note_key(bob_priv, eph_pub, wrapped, msg_id);
  EXPECT_TRUE(constant_time_equal(opened, nk));

  // Neu ben gui ghep nguoc thu tu salt (recipient_pk || eph_pk) thi giai ma phai that bai
  Bytes reversed_salt = bob_pub;
  reversed_salt.insert(reversed_salt.end(), eph_pub.begin(), eph_pub.end());
  SecureBytes wrong_session = hkdf_sha256(expected_shared, reversed_salt, kE2eHkdfInfo, kKeySize);
  const Bytes wrong_wrapped = wrap_key(wrong_session, nk, KeyPurpose::NoteKeyE2E, msg_id);
  EXPECT_CRYPTO_ERROR(e2e_open_note_key(bob_priv, eph_pub, wrong_wrapped, msg_id),
                      ErrorCode::AuthFailed);
}

TEST(E2eSealOpen, FullNoteEncryptionAndE2eKeyTransferRoundTrip) {
  const X25519KeyPair bob = x25519_generate();
  const SecureBytes nk = random_secure(kKeySize);
  const Bytes note_plain = bytes_of("Noi dung ghi chu mat duoc chia se dau-cuoi cho Bob.");
  const Bytes encrypted_blob = encrypt_buffer(nk, note_plain);

  // Alice dong goi NK gui cho Bob (luon lay env.msg_id tra ve)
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

  // Server trao sang msg_id hop le khac -> sai AAD -> AuthFailed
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

TEST(E2eSealOpen, DistinguishesClientInvalidArgumentsAndServerMalformedData) {
  const X25519KeyPair bob = x25519_generate();
  const SecureBytes nk = random_secure(kKeySize);
  const E2eEnvelope env = e2e_seal_note_key(nk, bob.public_key);

  // Phia gui (doi so do client truyen sai) -> InvalidArgument
  EXPECT_CRYPTO_ERROR(e2e_seal_note_key(Bytes(16, 1), bob.public_key), ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(e2e_seal_note_key(nk, Bytes(31, 1)), ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(e2e_seal_note_key(nk, Bytes(32, 0)), ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(e2e_seal_note_key(nk, bob.public_key, "bad-msg-id"),
                      ErrorCode::InvalidArgument);

  // Phia nhan: khoa rieng cuc bo cua client sai kich thuoc -> InvalidArgument
  EXPECT_CRYPTO_ERROR(
      e2e_open_note_key(Bytes(16, 1), env.eph_pk, env.wrapped_nk, env.msg_id),
      ErrorCode::InvalidArgument);

  // Phia nhan: du lieu goi tin tu server sai dinh dang (eph_pk, msg_id, wrapped_nk)
  // -> dong nhat tra MalformedData (khop voi e2e_from_wire)
  EXPECT_CRYPTO_ERROR(
      e2e_open_note_key(bob.private_key, Bytes(31, 1), env.wrapped_nk, env.msg_id),
      ErrorCode::MalformedData);
  EXPECT_CRYPTO_ERROR(
      e2e_open_note_key(bob.private_key, Bytes(32, 0), env.wrapped_nk, env.msg_id),
      ErrorCode::MalformedData);
  EXPECT_CRYPTO_ERROR(
      e2e_open_note_key(bob.private_key, env.eph_pk, env.wrapped_nk, "bad-msg-id"),
      ErrorCode::MalformedData);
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

  // Goi wire bi hong dinh dang -> MalformedData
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
