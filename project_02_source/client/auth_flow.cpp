#include "auth_flow.h"

#include <chrono>
#include <nlohmann/json.hpp>

#include "crypto/crypto.h"
#include "jwt_util.h"

namespace client {
namespace {

using json = nlohmann::json;

// Xoa noi dung chuoi khi ra khoi pham vi (dung cho payload chua auth_key).
struct WipeOnExit {
  std::string& s;
  ~WipeOnExit() { crypto::secure_wipe(&s[0], s.size()); }
};

std::string string_field(const json& j, const char* key) {
  const auto it = j.find(key);
  if (it == j.end() || !it->is_string()) {
    throw ClientError(std::string("Phan hoi tu server thieu truong: ") + key);
  }
  return it->get<std::string>();
}

std::uint32_t u32_field(const json& j, const char* key) {
  const auto it = j.find(key);
  if (it == j.end() || !it->is_number_unsigned()) {
    throw ClientError(std::string("Phan hoi tu server thieu truong: ") + key);
  }
  return it->get<std::uint32_t>();
}

crypto::Bytes decode_b64(const std::string& text, const char* what) {
  try {
    return crypto::base64url_decode(text);
  } catch (const crypto::Error&) {
    throw ClientError(std::string("Du lieu '") + what + "' khong dung dinh dang base64url.");
  }
}

// Tham so KDF va salt den tu server: tu choi neu ngoai khoang chap nhan (chong ha cap tham so).
crypto::LoginKeys derive_keys_checked(std::string_view password, const crypto::Bytes& salt,
                                      const crypto::Argon2Params& params) {
  try {
    return crypto::derive_login_keys(password, salt, params);
  } catch (const crypto::Error& e) {
    if (e.code() == crypto::ErrorCode::InvalidArgument) {
      throw ClientError(
          "Tham so KDF hoac salt do server tra ve khong an toan/khong hop le. Tu choi dang nhap.");
    }
    throw;
  }
}

}  // namespace

std::int64_t now_unix() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

bool is_valid_username(std::string_view u) {
  if (u.size() < 3 || u.size() > 64) return false;
  for (const unsigned char c : u) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                    c == '_' || c == '.' || c == '-';
    if (!ok) return false;
  }
  return true;
}

crypto::UnlockedAccount register_account(const ApiClient& api, std::string_view username,
                                         std::string_view password) {
  if (!is_valid_username(username)) {
    throw ClientError("Ten dang nhap phai dai 3-64 ky tu, chi gom chu, so, '_', '.', '-'.");
  }
  if (password.size() < kMinPasswordLength) {
    throw ClientError("Mat khau phai co it nhat " + std::to_string(kMinPasswordLength) + " ky tu.");
  }

  crypto::RegistrationResult r = crypto::create_account(password);
  const crypto::RegistrationRequest& req = r.request;

  json body = {{"user_id", req.user_id},
               {"username", std::string(username)},
               {"salt", crypto::base64url_encode(req.salt)},
               {"auth_key", crypto::base64url_encode(req.auth_key)},
               {"public_key", crypto::base64url_encode(req.public_key)},
               {"wrapped_uk", crypto::base64url_encode(req.wrapped_uk)},
               {"wrapped_private_key", crypto::base64url_encode(req.wrapped_private_key)},
               {"kdf_m_kib", req.kdf_params.memory_kib},
               {"kdf_t", req.kdf_params.iterations},
               {"kdf_p", req.kdf_params.parallelism}};
  WipeOnExit wipe_auth_key{body["auth_key"].get_ref<std::string&>()};
  std::string payload = body.dump();
  WipeOnExit wipe_payload{payload};

  api.request_ok("POST", "/api/auth/register", payload, "application/json");
  return std::move(r.account);
}

Session login(const ApiClient& api, std::string_view username, std::string_view password) {
  if (!is_valid_username(username)) throw ClientError("Ten dang nhap khong hop le.");
  if (password.empty()) throw ClientError("Mat khau rong.");

  // 1. Lay salt + tham so KDF (server tra salt gia cho ten khong ton tai).
  const json salt_info = api.get_json("/api/auth/salt?username=" + std::string(username));
  const std::string salt_text = string_field(salt_info, "salt");
  const crypto::Bytes salt = decode_b64(salt_text, "salt");
  crypto::Argon2Params params{};
  params.memory_kib = u32_field(salt_info, "kdf_m_kib");
  params.iterations = u32_field(salt_info, "kdf_t");
  params.parallelism = u32_field(salt_info, "kdf_p");

  // 2. Dan xuat khoa (co kiem tra tham so) roi dang nhap bang auth_key.
  const crypto::LoginKeys keys = derive_keys_checked(password, salt, params);
  json body = {{"username", std::string(username)},
               {"auth_key", crypto::base64url_encode(keys.auth_key)}};
  WipeOnExit wipe_auth_key{body["auth_key"].get_ref<std::string&>()};
  std::string payload = body.dump();
  WipeOnExit wipe_payload{payload};
  const ApiResponse resp = api.request_ok("POST", "/api/auth/login", payload, "application/json");

  const json out = json::parse(resp.body, nullptr, /*allow_exceptions=*/false);
  if (!out.is_object()) throw ClientError("Phan hoi dang nhap cua server khong hop le.");

  Session s;
  s.server_url = api.base_url();
  s.username = std::string(username);
  s.token = string_field(out, "token");
  s.user_id = string_field(out, "user_id");
  s.wrapped_uk = string_field(out, "wrapped_uk");
  s.wrapped_private_key = string_field(out, "wrapped_private_key");
  s.salt = salt_text;
  s.kdf_m_kib = params.memory_kib;
  s.kdf_t = params.iterations;
  s.kdf_p = params.parallelism;

  // 3. Mo khoa de chac chan du lieu server tra ve dung va mat khau khop voi khoa da boc.
  try {
    (void)crypto::unlock_account(keys, s.user_id, decode_b64(s.wrapped_uk, "wrapped_uk"),
                                 decode_b64(s.wrapped_private_key, "wrapped_private_key"));
  } catch (const crypto::Error& e) {
    if (e.code() == crypto::ErrorCode::AuthFailed || e.code() == crypto::ErrorCode::MalformedData) {
      throw ClientError("Khong mo duoc khoa tai khoan: du lieu tu server bi loi hoac bi sua.");
    }
    throw;
  }
  return s;
}

crypto::UnlockedAccount unlock_session_keys(const Session& s, std::string_view password) {
  if (password.empty()) throw ClientError("Mat khau rong.");
  const crypto::Bytes salt = decode_b64(s.salt, "salt");
  const crypto::Argon2Params params{s.kdf_m_kib, s.kdf_t, s.kdf_p};
  const crypto::LoginKeys keys = derive_keys_checked(password, salt, params);
  try {
    return crypto::unlock_account(keys, s.user_id, decode_b64(s.wrapped_uk, "wrapped_uk"),
                                  decode_b64(s.wrapped_private_key, "wrapped_private_key"));
  } catch (const crypto::Error& e) {
    if (e.code() == crypto::ErrorCode::AuthFailed) {
      throw ClientError("Mat khau khong dung (hoac tep phien da bi sua).");
    }
    if (e.code() == crypto::ErrorCode::MalformedData) {
      throw ClientError("Tep phien bi hong. Hay dang nhap lai.");
    }
    throw;
  }
}

std::optional<std::int64_t> session_expiry(const Session& s) { return jwt_expiry(s.token); }

bool is_session_expired(const Session& s, std::int64_t now) {
  const auto exp = session_expiry(s);
  return exp.has_value() && *exp <= now;
}

Session require_session(const SessionStore& store) {
  const std::optional<Session> s = store.load();
  if (!s.has_value()) {
    throw ClientError("Chua dang nhap. Hay chay: client login --username <ten>");
  }
  if (is_session_expired(*s, now_unix())) {
    throw ClientError("Phien dang nhap da het han. Hay chay lai: client login --username " +
                      s->username);
  }
  return *s;
}

ApiClient make_api_client(const Session& s) {
  ApiClient api(s.server_url);
  api.set_token(s.token);
  return api;
}

}  // namespace client
