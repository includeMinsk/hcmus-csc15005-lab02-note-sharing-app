#include <gtest/gtest.h>

#include <algorithm>
#include <memory>
#include <set>

#include "test_util.h"

using namespace crypto;

namespace {
  // "mat khau" co dau, UTF-8 viet bang ma thoat de khong phu thuoc encoding cua file nguon.
  const std::string kPassword = "m\xE1\xBA\xADt kh\xE1\xBA\xA9u Vi\xE1\xBB\x87t 123!";
}  // namespace

// ---------- ID ----------
TEST(ObjectId, GeneratedIdsAreValidAndUnique) {
  std::set<std::string> seen;
  for (int i = 0; i < 100; ++i) {
    const std::string id = new_object_id();
    EXPECT_EQ(id.size(), kObjectIdLength);
    EXPECT_TRUE(is_valid_object_id(id)) << id;
    EXPECT_TRUE(seen.insert(id).second);
  }
}

TEST(ObjectId, NeverStartsWithDashSoItIsSafeAsACommandLineArgument) {
  // Neu khong loai bo, xac suat khong co ID nao bat dau bang '-' trong 20000 lan la (63/64)^20000 ~ 1e-136.
  for (int i = 0; i < 20000; ++i) {
    const std::string id = new_object_id();
    ASSERT_NE(id.front(), '-') << id;
    ASSERT_TRUE(is_valid_object_id(id)) << id;
  }
}

TEST(ObjectId, StillAcceptsExistingIdsThatStartWithDash) {
  Bytes raw(16, 0x00);
  raw[0] = 0xF8;  // 6 bit dau = 111110 = 62 = '-'
  const std::string id = base64url_encode(raw);
  ASSERT_EQ(id.front(), '-');
  EXPECT_TRUE(is_valid_object_id(id));  // ID cu trong CSDL van hop le
}

TEST(ObjectId, RejectsMalformed) {
  const std::string ok = new_object_id();
  EXPECT_FALSE(is_valid_object_id(""));
  EXPECT_FALSE(is_valid_object_id(ok.substr(0, 21)));
  EXPECT_FALSE(is_valid_object_id(ok + "A"));
  EXPECT_FALSE(is_valid_object_id(ok.substr(0, 21) + "="));   // dau dem
  EXPECT_FALSE(is_valid_object_id(ok.substr(0, 21) + "+"));   // khong thuoc url-safe
  EXPECT_FALSE(is_valid_object_id(std::string(22, 'B')));     // bit thua cuoi khac 0 (khong chuan)
  EXPECT_TRUE(is_valid_object_id(std::string(21, 'A') + "A"));
}

// ---------- Tham so KDF ----------
TEST(KdfParams, AcceptsRangeAndRejectsDowngradeOrAbuse) {
  EXPECT_NO_THROW(validate_kdf_params(kArgon2Client));
  EXPECT_NO_THROW(validate_kdf_params(Argon2Params{ 128 * 1024, 4, 2 }));  // nang cap len van duoc
  // Ha cap
  EXPECT_CRYPTO_ERROR(validate_kdf_params(Argon2Params{ 8 * 1024, 3, 1 }), ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(validate_kdf_params(Argon2Params{ 64 * 1024, 1, 1 }), ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(validate_kdf_params(Argon2Params{ 64 * 1024, 3, 0 }), ErrorCode::InvalidArgument);
  // Treo may client
  EXPECT_CRYPTO_ERROR(validate_kdf_params(Argon2Params{ 4u * 1024 * 1024, 3, 1 }), ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(validate_kdf_params(Argon2Params{ 64 * 1024, 1000, 1 }), ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(validate_kdf_params(Argon2Params{ 64 * 1024, 3, 64 }), ErrorCode::InvalidArgument);
}

TEST(LoginKeys, RejectsBadInputBeforeDoingWork) {
  const Bytes salt = random_bytes(kSaltSize);
  EXPECT_CRYPTO_ERROR(derive_login_keys("", salt, kArgon2Client), ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(derive_login_keys("pw", Bytes(8, 1), kArgon2Client), ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(derive_login_keys("pw", salt, Argon2Params{ 1024, 1, 1 }), ErrorCode::InvalidArgument);
}

// ---------- Dang ky / dang nhap (dung chung mot tai khoan de tiet kiem thoi gian Argon2) ----------
class AccountTest : public ::testing::Test {
protected:
  static void SetUpTestSuite() { reg_ = std::make_unique<RegistrationResult>(create_account(kPassword)); }
  static void TearDownTestSuite() { reg_.reset(); }
  static std::unique_ptr<RegistrationResult> reg_;
};
std::unique_ptr<RegistrationResult> AccountTest::reg_;

TEST_F(AccountTest, RequestHasExpectedShape) {
  const RegistrationRequest& r = reg_->request;
  EXPECT_TRUE(is_valid_object_id(r.user_id));
  EXPECT_EQ(r.salt.size(), kSaltSize);
  EXPECT_EQ(r.kdf_params.memory_kib, kArgon2Client.memory_kib);
  EXPECT_EQ(r.kdf_params.iterations, kArgon2Client.iterations);
  EXPECT_EQ(r.kdf_params.parallelism, kArgon2Client.parallelism);
  EXPECT_EQ(r.auth_key.size(), 32u);
  EXPECT_EQ(r.public_key.size(), 32u);
  EXPECT_EQ(r.wrapped_uk.size(), 60u);           // nonce 12 + khoa 32 + tag 16
  EXPECT_EQ(r.wrapped_private_key.size(), 60u);
}

TEST_F(AccountTest, RequestNeverContainsPlaintextSecrets) {
  const RegistrationRequest& r = reg_->request;
  const UnlockedAccount& a = reg_->account;
  auto contains = [](ByteView haystack, ByteView needle)
    {
      if (needle.size() > haystack.size()) return false;
      for (std::size_t i = 0; i + needle.size() <= haystack.size(); ++i) {
        if (std::equal(needle.data(), needle.data() + needle.size(), haystack.data() + i)) return true;
      }
      return false;
    };
  for (const Bytes* field : { &r.salt, &r.public_key, &r.wrapped_uk, &r.wrapped_private_key }) {
    EXPECT_FALSE(contains(*field, a.uk));
    EXPECT_FALSE(contains(*field, a.private_key));
  }
  EXPECT_FALSE(constant_time_equal(r.auth_key, a.uk));
  EXPECT_FALSE(constant_time_equal(r.auth_key, a.private_key));
  EXPECT_EQ(r.user_id, a.user_id);
  EXPECT_EQ(r.public_key, a.public_key);
}

TEST_F(AccountTest, LoginRecoversTheSameKeysAndAuthKey) {
  const RegistrationRequest& r = reg_->request;
  const LoginKeys keys = derive_login_keys(kPassword, r.salt, r.kdf_params);
  EXPECT_TRUE(constant_time_equal(keys.auth_key, r.auth_key));        // server nhan ra dung auth_key
  EXPECT_FALSE(constant_time_equal(keys.auth_key, keys.kek));         // tach auth_key va KEK (G0 muc 2)

  const UnlockedAccount a = unlock_account(keys, r.user_id, r.wrapped_uk, r.wrapped_private_key);
  EXPECT_EQ(a.user_id, r.user_id);
  EXPECT_TRUE(constant_time_equal(a.uk, reg_->account.uk));
  EXPECT_TRUE(constant_time_equal(a.private_key, reg_->account.private_key));
  EXPECT_EQ(a.public_key, r.public_key);
}

TEST_F(AccountTest, WrongPasswordCannotUnlock) {
  const RegistrationRequest& r = reg_->request;
  const LoginKeys keys = derive_login_keys(kPassword + "x", r.salt, r.kdf_params);
  EXPECT_FALSE(constant_time_equal(keys.auth_key, r.auth_key));
  EXPECT_CRYPTO_ERROR(unlock_account(keys, r.user_id, r.wrapped_uk, r.wrapped_private_key),
    ErrorCode::AuthFailed);
}

TEST_F(AccountTest, WrappedKeysAreBoundToUserId) {
  const RegistrationRequest& r = reg_->request;
  const LoginKeys keys = derive_login_keys(kPassword, r.salt, r.kdf_params);
  EXPECT_CRYPTO_ERROR(
    unlock_account(keys, new_object_id(), r.wrapped_uk, r.wrapped_private_key), ErrorCode::AuthFailed);
  EXPECT_CRYPTO_ERROR(unlock_account(keys, "not-an-id", r.wrapped_uk, r.wrapped_private_key),
    ErrorCode::MalformedData);
}

TEST_F(AccountTest, ServerCannotSwapOrTamperWrappedBlobs) {
  const RegistrationRequest& r = reg_->request;
  const LoginKeys keys = derive_login_keys(kPassword, r.salt, r.kdf_params);
  // Doi cho hai blob
  EXPECT_CRYPTO_ERROR(unlock_account(keys, r.user_id, r.wrapped_private_key, r.wrapped_uk),
    ErrorCode::AuthFailed);
  // Sua mot byte
  Bytes bad_uk = r.wrapped_uk;
  bad_uk[20] ^= 0x01;
  EXPECT_CRYPTO_ERROR(unlock_account(keys, r.user_id, bad_uk, r.wrapped_private_key), ErrorCode::AuthFailed);
  Bytes bad_pk = r.wrapped_private_key;
  bad_pk[20] ^= 0x01;
  EXPECT_CRYPTO_ERROR(unlock_account(keys, r.user_id, r.wrapped_uk, bad_pk), ErrorCode::AuthFailed);
  // Cat ngan
  EXPECT_CRYPTO_ERROR(unlock_account(keys, r.user_id, Bytes(10, 0), r.wrapped_private_key),
    ErrorCode::MalformedData);
}

TEST_F(AccountTest, NoteKeysRoundTripAndAreBound) {
  const UnlockedAccount& a = reg_->account;
  const std::string note1 = new_object_id(), note2 = new_object_id();
  const SecureBytes nk = generate_note_key();
  EXPECT_EQ(nk.size(), 32u);
  EXPECT_FALSE(constant_time_equal(nk, generate_note_key()));

  const Bytes w = wrap_note_key(a.uk, nk, note1);
  EXPECT_EQ(w.size(), 60u);
  EXPECT_TRUE(constant_time_equal(unwrap_note_key(a.uk, w, note1), nk));
  EXPECT_CRYPTO_ERROR(unwrap_note_key(a.uk, w, note2), ErrorCode::AuthFailed);               // sang ghi chu khac
  EXPECT_CRYPTO_ERROR(unwrap_note_key(random_secure(32), w, note1), ErrorCode::AuthFailed);  // sai UK
  EXPECT_CRYPTO_ERROR(unwrap_note_key(a.uk, reg_->request.wrapped_uk, note1), ErrorCode::AuthFailed);  // sai muc dich
  EXPECT_CRYPTO_ERROR(wrap_note_key(a.uk, nk, "bad id"), ErrorCode::InvalidArgument);
  EXPECT_CRYPTO_ERROR(wrap_note_key(a.uk, Bytes(16, 1), note1), ErrorCode::InvalidArgument);
}

TEST_F(AccountTest, PrivateKeyWorksForEndToEndAgreement) {
  const RegistrationResult other = create_account("another password");
  const SecureBytes s1 = x25519_shared_secret(reg_->account.private_key, other.account.public_key);
  const SecureBytes s2 = x25519_shared_secret(other.account.private_key, reg_->account.public_key);
  EXPECT_TRUE(constant_time_equal(s1, s2));
}

TEST(Account, SamePasswordGivesDifferentAccounts) {
  const RegistrationResult a = create_account("same password"), b = create_account("same password");
  EXPECT_NE(a.request.user_id, b.request.user_id);
  EXPECT_NE(a.request.salt, b.request.salt);
  EXPECT_FALSE(constant_time_equal(a.request.auth_key, b.request.auth_key));  // server khong thay hai nguoi trung mat khau
  EXPECT_NE(a.request.wrapped_uk, b.request.wrapped_uk);
  EXPECT_CRYPTO_ERROR(create_account(""), ErrorCode::InvalidArgument);
}

TEST(Account, KeysAreDeterministicForSameInputs) {
  const Bytes salt = random_bytes(kSaltSize);
  const LoginKeys a = derive_login_keys("pw", salt, kArgon2Client);
  const LoginKeys b = derive_login_keys("pw", salt, kArgon2Client);
  EXPECT_TRUE(constant_time_equal(a.auth_key, b.auth_key));
  EXPECT_TRUE(constant_time_equal(a.kek, b.kek));
  const LoginKeys c = derive_login_keys("pw", random_bytes(kSaltSize), kArgon2Client);
  EXPECT_FALSE(constant_time_equal(a.auth_key, c.auth_key));
  EXPECT_FALSE(constant_time_equal(a.kek, c.kek));
}

// Ghi lai gioi han da biet (xem account.h): chua chuan hoa Unicode.
TEST(Account, KnownLimitationNoUnicodeNormalization) {
  const Bytes salt = random_bytes(kSaltSize);
  const std::string composed = "\xC3\xA9";   // "e" co dau, dang dung san (NFC)
  const std::string decomposed = "e\xCC\x81";  // "e" + dau tu hop (NFD)
  const LoginKeys a = derive_login_keys(composed, salt, kArgon2Client);
  const LoginKeys b = derive_login_keys(decomposed, salt, kArgon2Client);
  EXPECT_FALSE(constant_time_equal(a.auth_key, b.auth_key));
}
