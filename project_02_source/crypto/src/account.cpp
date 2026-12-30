// account.cpp - B2: dan xuat khoa tu mat khau, boc/mo UK, khoa rieng, NK.
#include "crypto/account.h"

#include "crypto/keywrap.h"
#include "internal.h"

namespace crypto {
namespace {

constexpr std::uint32_t kMaxMemoryKib = 1024 * 1024;  // 1 GiB
constexpr std::uint32_t kMaxIterations = 16;
constexpr std::uint32_t kMaxParallelism = 8;

void require_object_id(std::string_view id, const char* what) {
  if (!is_valid_object_id(id)) {
    detail::fail(ErrorCode::InvalidArgument, std::string(what) + " is not a valid object id");
  }
}

}  // namespace

// ---- ID ----
std::string new_object_id() {
  // Bang chu base64url co '-': khoang 1/64 ID se bat dau bang '-' va bi CLI hieu nham la tuy chon
  // (vd `client download <id>`). Sinh lai cho den khi ky tu dau khac '-'. Loai bo dung mot
  // gia tri cua ky tu dau nen cac ID con lai van phan phoi deu; mat khoang 0,02 bit entropy.
  // is_valid_object_id van chap nhan ID bat dau bang '-' (ID da tao truoc day van dung duoc).
  constexpr int kMaxAttempts = 100;  // chi de tranh vong lap vo han neu bo sinh ngau nhien hong
  for (int i = 0; i < kMaxAttempts; ++i) {
    std::string id = base64url_encode(random_bytes(16));
    if (id.front() != '-') return id;
  }
  detail::fail(ErrorCode::RandomFailed, "could not generate an object id");
}

bool is_valid_object_id(std::string_view id) {
  if (id.size() != kObjectIdLength) return false;
  try {
    // base64url_decode da tu choi ky tu la, dem '=', va bit thua khac 0.
    return base64url_decode(id).size() == 16;
  } catch (const Error&) {
    return false;
  }
}

// ---- Tham so KDF ----
void validate_kdf_params(const Argon2Params& p) {
  if (p.memory_kib < kArgon2Client.memory_kib || p.iterations < kArgon2Client.iterations ||
      p.parallelism < 1 || p.memory_kib > kMaxMemoryKib || p.iterations > kMaxIterations ||
      p.parallelism > kMaxParallelism) {
    detail::fail(ErrorCode::InvalidArgument, "KDF parameters outside the accepted range");
  }
}

// ---- Dan xuat khoa ----
LoginKeys derive_login_keys(std::string_view password, ByteView salt, const Argon2Params& params) {
  if (password.empty()) detail::fail(ErrorCode::InvalidArgument, "password is empty");
  validate_kdf_params(params);

  SecureBytes mk = argon2id(password, salt, params, kKeySize);
  LoginKeys keys;
  keys.auth_key = hkdf_sha256(mk, ByteView(), kHkdfLabelAuth);
  keys.kek = hkdf_sha256(mk, ByteView(), kHkdfLabelKek);
  return keys;  // mk tu xoa khi ra khoi pham vi
}

UnlockedAccount unlock_account(const LoginKeys& keys, std::string_view user_id,
                               ByteView wrapped_uk, ByteView wrapped_private_key) {
  if (!is_valid_object_id(user_id)) {
    detail::fail(ErrorCode::MalformedData, "server returned an invalid user id");
  }
  UnlockedAccount acc;
  acc.user_id = std::string(user_id);
  acc.uk = unwrap_key(keys.kek, wrapped_uk, KeyPurpose::UserKeyByKek, user_id);
  acc.private_key = unwrap_key(acc.uk, wrapped_private_key, KeyPurpose::PrivateKeyByUk, user_id);
  if (acc.uk.size() != kKeySize || acc.private_key.size() != kX25519KeySize) {
    detail::fail(ErrorCode::MalformedData, "unwrapped key has unexpected size");
  }
  acc.public_key = x25519_public_from_private(acc.private_key);
  return acc;
}

// ---- Dang ky ----
RegistrationResult create_account(std::string_view password) {
  if (password.empty()) detail::fail(ErrorCode::InvalidArgument, "password is empty");

  RegistrationResult r;
  RegistrationRequest& req = r.request;
  req.user_id = new_object_id();
  req.salt = random_bytes(kSaltSize);
  req.kdf_params = kArgon2Client;

  LoginKeys keys = derive_login_keys(password, req.salt, req.kdf_params);
  req.auth_key = std::move(keys.auth_key);

  SecureBytes uk = random_secure(kKeySize);
  X25519KeyPair kp = x25519_generate();
  req.public_key = kp.public_key;
  req.wrapped_uk = wrap_key(keys.kek, uk, KeyPurpose::UserKeyByKek, req.user_id);
  req.wrapped_private_key = wrap_key(uk, kp.private_key, KeyPurpose::PrivateKeyByUk, req.user_id);

  r.account.user_id = req.user_id;
  r.account.uk = std::move(uk);
  r.account.private_key = std::move(kp.private_key);
  r.account.public_key = std::move(kp.public_key);
  return r;  // keys.kek tu xoa khi ra khoi pham vi
}

// ---- NK ----
SecureBytes generate_note_key() { return random_secure(kKeySize); }

Bytes wrap_note_key(ByteView uk, ByteView note_key, std::string_view note_id) {
  require_object_id(note_id, "note_id");
  detail::require_size(note_key, kKeySize, "note key");
  return wrap_key(uk, note_key, KeyPurpose::NoteKeyByUk, note_id);
}

SecureBytes unwrap_note_key(ByteView uk, ByteView wrapped, std::string_view note_id) {
  require_object_id(note_id, "note_id");
  SecureBytes nk = unwrap_key(uk, wrapped, KeyPurpose::NoteKeyByUk, note_id);
  if (nk.size() != kKeySize) detail::fail(ErrorCode::MalformedData, "unwrapped note key has unexpected size");
  return nk;
}

}  // namespace crypto
