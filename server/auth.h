#pragma once

#include <httplib.h>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include "db.h"

namespace server_auth {

struct AuthConfig {
  std::string pepper;                    // tu bien moi truong SERVER_PEPPER
  std::string jwt_secret;                // tu bien moi truong JWT_SECRET (>= 32 byte)
  std::uint32_t jwt_ttl_seconds = 3600;  // mac dinh 1 gio
};

struct AuthResult {
  bool ok = false;
  bool has_token = false;  // dung cho che do tuy chon (/s/{share_id})
  std::string user_id;
  std::string error_code;
  std::string error_message;
};

class AuthService {
 public:
  AuthService(server_db::Database& db, AuthConfig config);

  // Dang ky 3 route xac thuc:
  //   GET  /api/auth/salt?username=...
  //   POST /api/auth/register
  //   POST /api/auth/login
  void register_routes(httplib::Server& svr);

  // Middleware kiem tra JWT tu header "Authorization: Bearer <token>".
  // - required = true : thieu/sai/het han -> ok = false (tra 401).
  // - required = false: khong co header -> ok = true, has_token = false;
  //                     co header nhung sai/het han -> ok = false (tra 401).
  AuthResult authenticate_request(const httplib::Request& req, bool required) const;

  // Public de unit test goi truc tiep khong can mo cong HTTP.
  std::string make_fake_salt(std::string_view username) const;
  std::string issue_jwt(const std::string& user_id) const;
  std::optional<std::string> verify_jwt(const std::string& token,
                                        std::string& err_out) const;

 private:
  void handle_salt(const httplib::Request& req, httplib::Response& res);
  void handle_register(const httplib::Request& req, httplib::Response& res);
  void handle_login(const httplib::Request& req, httplib::Response& res);

  server_db::Database& db_;
  AuthConfig config_;
};

}  // namespace server_auth