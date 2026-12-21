#include <gtest/gtest.h>

#include <climits>

#include "test_util.h"

using namespace crypto;

TEST(Random, LengthAndDifference) {
  EXPECT_EQ(random_bytes(0).size(), 0u);
  EXPECT_EQ(random_bytes(32).size(), 32u);
  EXPECT_NE(random_bytes(32), random_bytes(32));
  EXPECT_EQ(random_secure(32).size(), 32u);
}

TEST(Hash, Sha256Vectors) {
  EXPECT_EQ(to_hex(sha256(std::string_view("abc"))),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  EXPECT_EQ(to_hex(sha256(ByteView())),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

TEST(Hash, ConstantTimeEqual) {
  EXPECT_TRUE(constant_time_equal(bytes_of("abc"), bytes_of("abc")));
  EXPECT_FALSE(constant_time_equal(bytes_of("abc"), bytes_of("abd")));
  EXPECT_FALSE(constant_time_equal(bytes_of("abc"), bytes_of("ab")));
  EXPECT_TRUE(constant_time_equal(ByteView(), ByteView()));
}

TEST(Hkdf, Rfc5869TestCase1) {
  const Bytes ikm(22, 0x0b);
  const Bytes salt = from_hex("000102030405060708090a0b0c");
  const Bytes info = from_hex("f0f1f2f3f4f5f6f7f8f9");
  const SecureBytes okm = hkdf_sha256(ikm, salt, info, 42);
  EXPECT_EQ(to_hex(okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
            "34007208d5b887185865");
}

TEST(Hkdf, Rfc5869TestCase3EmptySaltAndInfo) {
  const Bytes ikm(22, 0x0b);
  const SecureBytes okm = hkdf_sha256(ikm, ByteView(), ByteView(), 42);
  EXPECT_EQ(to_hex(okm),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
            "9d201395faa4b61a96c8");
}

TEST(Hkdf, DifferentLabelsGiveDifferentKeys) {  // G0: auth_key khac KEK
  const SecureBytes mk = random_secure(32);
  const SecureBytes a = hkdf_sha256(mk, ByteView(), std::string_view("auth"));
  const SecureBytes k = hkdf_sha256(mk, ByteView(), std::string_view("kek"));
  EXPECT_EQ(a.size(), 32u);
  EXPECT_FALSE(constant_time_equal(a, k));
}

TEST(Hkdf, BadArguments) {
  EXPECT_CRYPTO_ERROR(hkdf_sha256(ByteView(), ByteView(), ByteView()), ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(hkdf_sha256(bytes_of("k"), ByteView(), ByteView(), 0), ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(hkdf_sha256(bytes_of("k"), ByteView(), ByteView(), 255 * 32 + 1),
                      ErrorCode::InvalidArgument);
}

// Tham so nho de test chay nhanh; tham so that (kArgon2Client/Server) co test rieng.
static const Argon2Params kFast{256, 1, 1};

TEST(Argon2, DeterministicAndSensitive) {
  const Bytes salt(16, 0x02);
  const SecureBytes a = argon2id(bytes_of("password"), salt, kFast);
  const SecureBytes b = argon2id(bytes_of("password"), salt, kFast);
  EXPECT_EQ(a.size(), 32u);
  EXPECT_TRUE(constant_time_equal(a, b));

  EXPECT_FALSE(constant_time_equal(a, argon2id(bytes_of("passworD"), salt, kFast)));
  EXPECT_FALSE(constant_time_equal(a, argon2id(bytes_of("password"), Bytes(16, 0x03), kFast)));
  EXPECT_FALSE(constant_time_equal(a, argon2id(bytes_of("password"), salt, Argon2Params{256, 2, 1})));
  EXPECT_FALSE(constant_time_equal(a, argon2id(bytes_of("password"), salt, Argon2Params{512, 1, 1})));
  EXPECT_FALSE(constant_time_equal(a, argon2id(bytes_of("password"), salt, kFast, 32, bytes_of("pepper"))));
}

TEST(Argon2, OutputLengthAndMultiLane) {
  const Bytes salt(16, 0x07);
  EXPECT_EQ(argon2id(bytes_of("pw"), salt, kFast, 64).size(), 64u);
  EXPECT_EQ(argon2id(bytes_of("pw"), salt, Argon2Params{256, 1, 4}).size(), 32u);
  EXPECT_EQ(argon2id(ByteView(), salt, kFast).size(), 32u);  // mat khau rong van chay
}

TEST(Argon2, RealParametersRun) {
  const Bytes salt(16, 0x01);
  EXPECT_EQ(argon2id(bytes_of("pw"), salt, kArgon2Client).size(), 32u);
  EXPECT_EQ(argon2id(bytes_of("pw"), salt, kArgon2Server).size(), 32u);
}

TEST(Argon2, BadArguments) {
  EXPECT_CRYPTO_ERROR(argon2id(bytes_of("pw"), Bytes(8, 1), kFast), ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(argon2id(bytes_of("pw"), Bytes(16, 1), Argon2Params{256, 0, 1}),
                      ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(argon2id(bytes_of("pw"), Bytes(16, 1), kFast, 2), ErrorCode::InvalidArgument);
}

TEST(AesGcm, NistTestCase15) {
  const Bytes key = from_hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
  const Bytes iv = from_hex("cafebabefacedbaddecaf888");
  const Bytes pt = from_hex(
      "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
      "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255");
  const Bytes expected = from_hex(
      "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
      "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad"
      "b094dac5d93471bdec1a502270e3cc6c");
  EXPECT_EQ(aead_encrypt(key, iv, ByteView(), pt), expected);
  EXPECT_EQ(aead_decrypt(key, iv, ByteView(), expected), pt);
}

TEST(AesGcm, NistTestCase13EmptyPlaintext) {
  const Bytes key(32, 0), iv(12, 0);
  const Bytes out = aead_encrypt(key, iv, ByteView(), ByteView());
  EXPECT_EQ(to_hex(out), "530f8afbc74536b9a963b4f1c4cb738b");
  EXPECT_TRUE(aead_decrypt(key, iv, ByteView(), out).empty());
}

TEST(AesGcm, TamperingIsDetected) {
  const Bytes key = random_bytes(32), iv = random_bytes(12);
  const Bytes aad = bytes_of("hdr");
  Bytes ct = aead_encrypt(key, iv, aad, bytes_of("hello"));

  EXPECT_EQ(aead_decrypt(key, iv, aad, ct), bytes_of("hello"));
  EXPECT_CRYPTO_ERROR(aead_decrypt(key, iv, bytes_of("hdR"), ct), ErrorCode::AuthFailed);
  EXPECT_CRYPTO_ERROR(aead_decrypt(random_bytes(32), iv, aad, ct), ErrorCode::AuthFailed);
  EXPECT_CRYPTO_ERROR(aead_decrypt(key, random_bytes(12), aad, ct), ErrorCode::AuthFailed);
  for (std::size_t i = 0; i < ct.size(); ++i) {  // lat tung byte, ke ca tag
    Bytes bad = ct;
    bad[i] ^= 0x01;
    EXPECT_CRYPTO_ERROR(aead_decrypt(key, iv, aad, bad), ErrorCode::AuthFailed);
  }
}

TEST(AesGcm, BadSizes) {
  EXPECT_CRYPTO_ERROR(aead_encrypt(Bytes(16, 0), Bytes(12, 0), ByteView(), ByteView()),
                      ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(aead_encrypt(Bytes(32, 0), Bytes(8, 0), ByteView(), ByteView()),
                      ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(aead_decrypt(Bytes(32, 0), Bytes(12, 0), ByteView(), Bytes(5, 0)),
                      ErrorCode::MalformedData);
}

TEST(SealOpen, RoundTripAndFreshNonce) {
  const Bytes key = random_bytes(32), aad = bytes_of("name");
  const Bytes s1 = seal(key, aad, bytes_of("report.pdf"));
  const Bytes s2 = seal(key, aad, bytes_of("report.pdf"));
  EXPECT_EQ(s1.size(), 12u + 10u + 16u);
  EXPECT_NE(s1, s2);  // nonce moi moi lan
  EXPECT_EQ(open(key, aad, s1), bytes_of("report.pdf"));
  EXPECT_CRYPTO_ERROR(open(key, bytes_of("other"), s1), ErrorCode::AuthFailed);
  EXPECT_CRYPTO_ERROR(open(key, aad, Bytes(10, 0)), ErrorCode::MalformedData);
  const SecureBytes sec = open_secure(key, aad, s1);
  EXPECT_EQ(sec.size(), 10u);
}

TEST(X25519, Rfc7748Vectors) {
  const Bytes a_priv = from_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
  const Bytes a_pub = from_hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
  const Bytes b_priv = from_hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
  const Bytes b_pub = from_hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
  const std::string shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

  EXPECT_EQ(x25519_public_from_private(a_priv), a_pub);
  EXPECT_EQ(x25519_public_from_private(b_priv), b_pub);
  EXPECT_EQ(to_hex(x25519_shared_secret(a_priv, b_pub)), shared);
  EXPECT_EQ(to_hex(x25519_shared_secret(b_priv, a_pub)), shared);
}

TEST(X25519, GenerateAgreeAndFingerprint) {
  const X25519KeyPair a = x25519_generate(), b = x25519_generate();
  EXPECT_EQ(a.public_key.size(), 32u);
  EXPECT_EQ(a.private_key.size(), 32u);
  EXPECT_NE(a.public_key, b.public_key);
  EXPECT_TRUE(constant_time_equal(x25519_shared_secret(a.private_key, b.public_key),
                                  x25519_shared_secret(b.private_key, a.public_key)));

  const std::string fp = fingerprint(a.public_key);
  EXPECT_EQ(fp.size(), 64u + 15u);  // 16 nhom x 4 ky tu + 15 dau cach
  EXPECT_EQ(fp, fingerprint(a.public_key));
  EXPECT_NE(fp, fingerprint(b.public_key));
}

TEST(X25519, RejectsBadInput) {
  const X25519KeyPair a = x25519_generate();
  EXPECT_CRYPTO_ERROR(x25519_shared_secret(a.private_key, Bytes(31, 1)), ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(x25519_shared_secret(Bytes(5, 1), a.public_key), ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(x25519_shared_secret(a.private_key, Bytes(32, 0)), ErrorCode::InvalidArgument);  // diem bac thap
}

TEST(Base64Url, Rfc4648Vectors) {
  EXPECT_EQ(base64url_encode(bytes_of("")), "");
  EXPECT_EQ(base64url_encode(bytes_of("f")), "Zg");
  EXPECT_EQ(base64url_encode(bytes_of("fo")), "Zm8");
  EXPECT_EQ(base64url_encode(bytes_of("foo")), "Zm9v");
  EXPECT_EQ(base64url_encode(bytes_of("foobar")), "Zm9vYmFy");
  EXPECT_EQ(base64url_decode("Zm9vYmFy"), bytes_of("foobar"));
  EXPECT_EQ(base64url_decode("Zg"), bytes_of("f"));
}

TEST(Base64Url, UrlSafeAlphabetAndRoundTrip) {
  const Bytes data = from_hex("fbffbe");
  EXPECT_EQ(base64url_encode(data), "-_--");
  for (std::size_t n = 0; n < 70; ++n) {
    const Bytes d = random_bytes(n);
    EXPECT_EQ(base64url_decode(base64url_encode(d)), d);
  }
}

TEST(Base64Url, RejectsMalformed) {
  EXPECT_CRYPTO_ERROR(base64url_decode("Zg=="), ErrorCode::MalformedData);   // co dem
  EXPECT_CRYPTO_ERROR(base64url_decode("Zm+v"), ErrorCode::MalformedData);   // '+' khong thuoc url-safe
  EXPECT_CRYPTO_ERROR(base64url_decode("Z"), ErrorCode::MalformedData);      // do dai sai
  EXPECT_CRYPTO_ERROR(base64url_decode("Zh"), ErrorCode::MalformedData);     // bit thua khac 0
}

TEST(SecureBytes, MoveSemantics) {
  SecureBytes a(4);
  a.data()[0] = 7;
  SecureBytes b = std::move(a);
  EXPECT_EQ(b.size(), 4u);
  EXPECT_TRUE(a.empty());  // NOLINT: kiem tra trang thai sau move
  b.wipe();
  EXPECT_TRUE(b.empty());
  const SecureBytes c = random_secure(8);
  const SecureBytes d = c.clone();
  EXPECT_TRUE(constant_time_equal(c, d));
}

TEST(Random, RejectsAbsurdSize) {
  EXPECT_CRYPTO_ERROR(random_bytes(static_cast<std::size_t>(INT_MAX) + 1), ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(random_secure(static_cast<std::size_t>(INT_MAX) + 1), ErrorCode::InvalidArgument);
}

TEST(X25519, FingerprintRequiresRaw32Bytes) {
  EXPECT_CRYPTO_ERROR(fingerprint(Bytes(31, 1)), ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(fingerprint(Bytes(33, 1)), ErrorCode::InvalidArgument);
  const Bytes pk = x25519_generate().public_key;
  EXPECT_CRYPTO_ERROR(fingerprint(bytes_of(base64url_encode(pk))), ErrorCode::InvalidArgument);  // nham base64url
}
