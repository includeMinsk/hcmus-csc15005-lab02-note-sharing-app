// api_client.h - Lop goi HTTP dung chung cho moi lenh CLI (A3, C1 CLI, D2...).
// Chi ho tro http:// (build hien tai khong bat HTTPS cua cpp-httplib).
#pragma once

#include <nlohmann/json.hpp>
#include <map>
#include <string>

#include "client_error.h"

namespace client
{

  // http_status() == 0: loi mang / dia chi khong hop le (khong co phan hoi tu server).
  class ApiError : public ClientError
  {
  public:
    ApiError(int http_status, std::string code, const std::string &message)
        : ClientError(message), http_status_(http_status), code_(std::move(code)) {}
    int http_status() const { return http_status_; }
    const std::string &code() const { return code_; } // truong "error" cua server, vd "invalid_credentials"

  private:
    int http_status_;
    std::string code_;
  };

  struct ApiResponse
  {
    int status = 0;
    std::string body;
    std::map<std::string, std::string> headers;
  };

  class ApiClient
  {
  public:
    // base_url dang "http://127.0.0.1:8080". Sai dinh dang/https -> ApiError(0, "unsupported_scheme").
    explicit ApiClient(std::string base_url);

    void set_token(std::string token) { token_ = std::move(token); }
    const std::string &base_url() const { return base_url_; }

    // Gui request tho. Chi nem ApiError khi loi mang; moi ma HTTP khac deu tra ve ApiResponse.
    // method: GET, POST, PUT, DELETE. content_type mac dinh application/json (dung
    // application/octet-stream khi PUT blob).
    ApiResponse request(const std::string &method, const std::string &path,
                        const std::string &body = {}, const std::string &content_type = {}) const;

    // Nhu request nhung moi ma ngoai 2xx deu nem ApiError (doc JSON {"error","message"} cua server).
    ApiResponse request_ok(const std::string &method, const std::string &path,
                           const std::string &body = {}, const std::string &content_type = {}) const;

    nlohmann::json get_json(const std::string &path) const;
    nlohmann::json post_json(const std::string &path, const nlohmann::json &body) const;

  private:
    std::string base_url_;
    std::string token_;
  };

  // Thong bao than thien cho nguoi dung tu mot ApiError (dung o main de in ra).
  std::string describe_api_error(const ApiError &e);

} // namespace client
