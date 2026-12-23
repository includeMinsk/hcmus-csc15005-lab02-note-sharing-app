#include "auth.h"

#define JWT_DISABLE_PICOJSON
#include <jwt-cpp/jwt.h>
#include <jwt-cpp/traits/nlohmann-json/traits.h>

#include <chrono>
#include <exception>
#include <nlohmann/json.hpp>
#include <string>
#include <utility>

#include "crypto/crypto.h"
#include "validation.h"

namespace server_auth {

namespace {

using json = nlohmann::json;
using jwt_traits = jwt::traits::nlohmann_json;

void send_json(httplib::Response& res, int status, const json& body) {
  res.status = status;
  res.set_content(body.dump(), "application/json");
}

void send_error(httplib::Response& res, int status, const std::string& code,
                const std::string& message) {
  send_json(res, status, json{{"error", code}, {"message", message}});
}

std::int64_t now_epoch_seconds() {
  using namespace std::chrono;
  return duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
}

bool is_valid_username(std::string_view u) {
  if (u.size() < 3 || u.size() > 64) return false;
  for (unsigned char c : u) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-';
    if (!ok) return false;
  }
  return true;
}

bool get_string_field(const json& obj, const char* key, std::string& out) {
  auto it = obj.find(key);
  if (it == obj.end() || !it->is_string()) return false;
  out = it->get<std::string>();
  return true;
}

std::uint32_t get_u32_or(const json& obj, const char* key, std::uint32_t fallback) {
  auto it = obj.find(key);
  if (it == obj.end() || !it->is_number_unsigned()) return fallback;
  return it->get<std::uint32_t>();
}

std::string col_text(sqlite3_stmt* stmt, int col) {
  const unsigned char* p = sqlite3_column_text(stmt, col);
  return p ? reinterpret_cast<const char*>(p) : "";
}

}  // namespace

AuthService::AuthService(server_db::Database& db, AuthConfig config)
    : db_(db), config_(std::move(config)) {}

void AuthService::register_routes(httplib::Server& svr) {
  svr.Get("/api/auth/salt",
          [this](const httplib::Request& req, httplib::Response& res) {
            handle_salt(req, res);
          });
  svr.Post("/api/auth/register",
           [this](const httplib::Request& req, httplib::Response& res) {
             handle_register(req, res);
           });
  svr.Post("/api/auth/login",
           [this](const httplib::Request& req, httplib::Response& res) {
             handle_login(req, res);
           });
}

std::string AuthService::make_fake_salt(std::string_view username) const {
  std::string info = "NoteShare/fake-salt/v1";
  info.push_back('\0');
  info.append(username);

  const auto derived = crypto::hkdf_sha256(
      crypto::ByteView(config_.pepper), crypto::ByteView{},
      crypto::ByteView(info), crypto::kSaltSize);
  return crypto::base64url_encode(derived);
}

std::string AuthService::issue_jwt(const std::string& user_id) const {
  const auto now = std::chrono::system_clock::now();
  const auto exp = now + std::chrono::seconds(config_.jwt_ttl_seconds);
  const std::string jti = crypto::base64url_encode(crypto::random_bytes(16));

  return jwt::create<jwt_traits>()
      .set_type("JWT")
      .set_subject(user_id)
      .set_id(jti)
      .set_issued_at(now)
      .set_expires_at(exp)
      .sign(jwt::algorithm::hs256{config_.jwt_secret});
}

std::optional<std::string> AuthService::verify_jwt(const std::string& token,
                                                   std::string& err_out) const {
  try {
    auto decoded = jwt::decode<jwt_traits>(token);
    auto verifier = jwt::verify<jwt_traits>().allow_algorithm(
        jwt::algorithm::hs256{config_.jwt_secret});
    verifier.verify(decoded);

    if (!decoded.has_subject()) {
      err_out = "Token thieu claim sub.";
      return std::nullopt;
    }
    const std::string sub = decoded.get_subject();
    if (!server_util::is_valid_canonical_id(sub)) {
      err_out = "Claim sub trong token khong hop le.";
      return std::nullopt;
    }
    return sub;
  } catch (const std::exception& ex) {
    err_out = ex.what();
    return std::nullopt;
  }
}

AuthResult AuthService::authenticate_request(const httplib::Request& req,
                                             bool required) const {
  AuthResult r;
  if (!req.has_header("Authorization")) {
    if (!required) {
      r.ok = true;
      r.has_token = false;
      return r;
    }
    r.error_code = "unauthorized";
    r.error_message = "Thieu header Authorization.";
    return r;
  }

  const std::string auth = req.get_header_value("Authorization");
  static constexpr std::string_view kPrefix = "Bearer ";
  if (auth.size() <= kPrefix.size() ||
      std::string_view(auth).substr(0, kPrefix.size()) != kPrefix) {
    r.error_code = "unauthorized";
    r.error_message = "Authorization phai co dang 'Bearer <token>'.";
    return r;
  }

  std::string err;
  auto sub = verify_jwt(auth.substr(kPrefix.size()), err);
  if (!sub.has_value()) {
    r.error_code = "unauthorized";
    r.error_message = "Token khong hop le hoac da het han.";
    return r;
  }

  r.ok = true;
  r.has_token = true;
  r.user_id = *sub;
  return r;
}

void AuthService::handle_salt(const httplib::Request& req,
                              httplib::Response& res) {
  if (!req.has_param("username")) {
    send_error(res, 400, "invalid_request", "Thieu tham so username.");
    return;
  }
  const std::string username = req.get_param_value("username");
  if (!is_valid_username(username)) {
    send_error(res, 400, "invalid_request", "username khong hop le.");
    return;
  }

  bool found = false;
  std::string salt;
  std::uint32_t m_kib = crypto::kArgon2Client.memory_kib;
  std::uint32_t t = crypto::kArgon2Client.iterations;
  std::uint32_t p = crypto::kArgon2Client.parallelism;

  const bool db_ok = db_.with_db([&](sqlite3* db) {
    sqlite3_stmt* stmt = nullptr;
    const char* sql =
        "SELECT salt, kdf_m_kib, kdf_t, kdf_p FROM users WHERE username = ?;";
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
      return false;
    }
    sqlite3_bind_text(stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);
    const int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
      found = true;
      salt = col_text(stmt, 0);
      m_kib = static_cast<std::uint32_t>(sqlite3_column_int(stmt, 1));
      t = static_cast<std::uint32_t>(sqlite3_column_int(stmt, 2));
      p = static_cast<std::uint32_t>(sqlite3_column_int(stmt, 3));
    }
    sqlite3_finalize(stmt);
    return rc == SQLITE_ROW || rc == SQLITE_DONE;
  });

  if (!db_ok) {
    send_error(res, 500, "internal_error", "Loi truy van co so du lieu.");
    return;
  }

  if (!found) {
    salt = make_fake_salt(username);
  }

  send_json(res, 200,
            json{{"salt", salt},
                 {"kdf_m_kib", m_kib},
                 {"kdf_t", t},
                 {"kdf_p", p}});
}

void AuthService::handle_register(const httplib::Request& req,
                                  httplib::Response& res) {
  json body;
  try {
    body = json::parse(req.body);
  } catch (const std::exception&) {
    send_error(res, 400, "invalid_json", "Body JSON khong hop le.");
    return;
  }

  std::string user_id, username, salt_b64, auth_key_b64;
  std::string public_key_b64, wrapped_uk_b64, wrapped_priv_b64;
  if (!body.is_object() ||
      !get_string_field(body, "user_id", user_id) ||
      !get_string_field(body, "username", username) ||
      !get_string_field(body, "salt", salt_b64) ||
      !get_string_field(body, "auth_key", auth_key_b64) ||
      !get_string_field(body, "public_key", public_key_b64) ||
      !get_string_field(body, "wrapped_uk", wrapped_uk_b64) ||
      !get_string_field(body, "wrapped_private_key", wrapped_priv_b64)) {
    send_error(res, 400, "missing_fields",
               "Thieu hoac sai kieu truong bat buoc trong JSON.");
    return;
  }

  const std::uint32_t client_m =
      get_u32_or(body, "kdf_m_kib", crypto::kArgon2Client.memory_kib);
  const std::uint32_t client_t =
      get_u32_or(body, "kdf_t", crypto::kArgon2Client.iterations);
  const std::uint32_t client_p =
      get_u32_or(body, "kdf_p", crypto::kArgon2Client.parallelism);

  if (!server_util::is_valid_canonical_id(user_id)) {
    send_error(res, 400, "invalid_user_id",
               "user_id phai la base64url khong dem dung 22 ky tu.");
    return;
  }
  if (!is_valid_username(username)) {
    send_error(res, 400, "invalid_username", "username khong hop le.");
    return;
  }

  auto client_salt = server_util::decode_canonical_base64url(salt_b64);
  auto auth_key = server_util::decode_canonical_base64url(auth_key_b64);
  if (!client_salt.has_value() || client_salt->size() < crypto::kSaltSize ||
      !auth_key.has_value() || auth_key->size() != crypto::kKeySize ||
      !server_util::is_valid_public_key(public_key_b64) ||
      !server_util::is_valid_wrapped_key(wrapped_uk_b64) ||
      !server_util::is_valid_wrapped_key(wrapped_priv_b64)) {
    send_error(res, 400, "invalid_encoding",
               "Du lieu khoa hoac salt sai dinh dang base64url/kich thuoc.");
    return;
  }

  crypto::SecureBytes auth_key_sec(*auth_key);
  crypto::secure_wipe(auth_key->data(), auth_key->size());

  const crypto::Bytes server_salt = crypto::random_bytes(crypto::kSaltSize);
  const crypto::SecureBytes auth_hash = crypto::argon2id(
      auth_key_sec, server_salt, crypto::kArgon2Server, crypto::kKeySize,
      crypto::ByteView(config_.pepper));

  const std::string server_salt_b64 = crypto::base64url_encode(server_salt);
  const std::string auth_hash_b64 = crypto::base64url_encode(auth_hash);
  const std::int64_t created_at = now_epoch_seconds();

  int sqlite_rc = SQLITE_OK;
  std::string sqlite_msg;
  db_.with_db([&](sqlite3* db) {
    sqlite3_stmt* stmt = nullptr;
    const char* sql = R"sql(
      INSERT INTO users(
        id, username, salt, kdf_m_kib, kdf_t, kdf_p,
        auth_hash, server_salt, server_kdf_m_kib, server_kdf_t, server_kdf_p,
        public_key, wrapped_uk, wrapped_private_key, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
    )sql";
    sqlite_rc = sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr);
    if (sqlite_rc != SQLITE_OK) {
      sqlite_msg = sqlite3_errmsg(db);
      return;
    }

    sqlite3_bind_text(stmt, 1, user_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, username.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, salt_b64.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 4, static_cast<int>(client_m));
    sqlite3_bind_int(stmt, 5, static_cast<int>(client_t));
    sqlite3_bind_int(stmt, 6, static_cast<int>(client_p));
    sqlite3_bind_text(stmt, 7, auth_hash_b64.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 8, server_salt_b64.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 9, static_cast<int>(crypto::kArgon2Server.memory_kib));
    sqlite3_bind_int(stmt, 10, static_cast<int>(crypto::kArgon2Server.iterations));
    sqlite3_bind_int(stmt, 11, static_cast<int>(crypto::kArgon2Server.parallelism));
    sqlite3_bind_text(stmt, 12, public_key_b64.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 13, wrapped_uk_b64.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 14, wrapped_priv_b64.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 15, created_at);

    sqlite_rc = sqlite3_step(stmt);
    if (sqlite_rc != SQLITE_DONE) {
      sqlite_msg = sqlite3_errmsg(db);
    }
    sqlite3_finalize(stmt);
  });

  if (sqlite_rc == SQLITE_CONSTRAINT || sqlite_rc == SQLITE_CONSTRAINT_UNIQUE ||
      sqlite_rc == SQLITE_CONSTRAINT_PRIMARYKEY) {
    if (sqlite_msg.find("users.id") != std::string::npos) {
      send_error(res, 409, "duplicate_user_id", "user_id da ton tai.");
    } else if (sqlite_msg.find("users.username") != std::string::npos) {
      send_error(res, 409, "duplicate_username", "username da ton tai.");
    } else {
      send_error(res, 409, "conflict", "Tai khoan bi trung ID hoac username.");
    }
    return;
  }
  if (sqlite_rc != SQLITE_DONE) {
    send_error(res, 500, "internal_error", "Khong tao duoc tai khoan.");
    return;
  }

  send_json(res, 201, json{{"user_id", user_id}, {"username", username}});
}

void AuthService::handle_login(const httplib::Request& req,
                               httplib::Response& res) {
  json body;
  try {
    body = json::parse(req.body);
  } catch (const std::exception&) {
    send_error(res, 400, "invalid_json", "Body JSON khong hop le.");
    return;
  }

  std::string username, auth_key_b64;
  if (!body.is_object() ||
      !get_string_field(body, "username", username) ||
      !get_string_field(body, "auth_key", auth_key_b64)) {
    send_error(res, 400, "missing_fields",
               "Thieu hoac sai kieu username/auth_key.");
    return;
  }
  if (!is_valid_username(username)) {
    send_error(res, 400, "invalid_username", "username khong hop le.");
    return;
  }

  auto auth_key = server_util::decode_canonical_base64url(auth_key_b64);
  if (!auth_key.has_value() || auth_key->size() != crypto::kKeySize) {
    send_error(res, 400, "invalid_auth_key", "auth_key sai dinh dang.");
    return;
  }
  crypto::SecureBytes auth_key_sec(*auth_key);
  crypto::secure_wipe(auth_key->data(), auth_key->size());

  bool found = false;
  std::string user_id, auth_hash_b64, server_salt_b64, wrapped_uk, wrapped_priv;
  crypto::Argon2Params s_params = crypto::kArgon2Server;

  const bool db_ok = db_.with_db([&](sqlite3* db) {
    sqlite3_stmt* stmt = nullptr;
    const char* sql = R"sql(
      SELECT id, auth_hash, server_salt, server_kdf_m_kib, server_kdf_t, server_kdf_p,
             wrapped_uk, wrapped_private_key
      FROM users WHERE username = ?;
    )sql";
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
      return false;
    }
    sqlite3_bind_text(stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);
    const int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
      found = true;
      user_id = col_text(stmt, 0);
      auth_hash_b64 = col_text(stmt, 1);
      server_salt_b64 = col_text(stmt, 2);
      s_params.memory_kib = static_cast<std::uint32_t>(sqlite3_column_int(stmt, 3));
      s_params.iterations = static_cast<std::uint32_t>(sqlite3_column_int(stmt, 4));
      s_params.parallelism = static_cast<std::uint32_t>(sqlite3_column_int(stmt, 5));
      wrapped_uk = col_text(stmt, 6);
      wrapped_priv = col_text(stmt, 7);
    }
    sqlite3_finalize(stmt);
    return rc == SQLITE_ROW || rc == SQLITE_DONE;
  });

  if (!db_ok) {
    send_error(res, 500, "internal_error", "Loi truy van co so du lieu.");
    return;
  }

  if (!found) {
    send_error(res, 401, "invalid_credentials",
               "Sai ten dang nhap hoac mat khau.");
    return;
  }

  auto stored_hash = server_util::decode_canonical_base64url(auth_hash_b64);
  auto server_salt = server_util::decode_canonical_base64url(server_salt_b64);
  if (!stored_hash.has_value() || !server_salt.has_value()) {
    send_error(res, 500, "internal_error", "Du lieu xac thuc trong DB bi loi.");
    return;
  }

  const crypto::SecureBytes candidate = crypto::argon2id(
      auth_key_sec, *server_salt, s_params, stored_hash->size(),
      crypto::ByteView(config_.pepper));

  if (!crypto::constant_time_equal(candidate, *stored_hash)) {
    send_error(res, 401, "invalid_credentials",
               "Sai ten dang nhap hoac mat khau.");
    return;
  }

  const std::string token = issue_jwt(user_id);
  send_json(res, 200,
            json{{"token", token},
                 {"user_id", user_id},
                 {"wrapped_uk", wrapped_uk},
                 {"wrapped_private_key", wrapped_priv}});
}

}  // namespace server_auth