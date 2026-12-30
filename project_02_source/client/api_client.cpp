#include "api_client.h"

#include <httplib.h>

namespace client
{
  namespace
  {

    std::string trim_trailing_slash(std::string s)
    {
      while (!s.empty() && s.back() == '/')
        s.pop_back();
      return s;
    }

    bool is_success(int status) { return status >= 200 && status < 300; }

  } // namespace

  ApiClient::ApiClient(std::string base_url) : base_url_(trim_trailing_slash(std::move(base_url)))
  {
    if (base_url_.rfind("http://", 0) != 0 || base_url_.size() <= 7)
    {
      throw ApiError(0, "unsupported_scheme",
                     "Dia chi server phai co dang http://host:port (chua ho tro https).");
    }
  }

  ApiResponse ApiClient::request(const std::string &method, const std::string &path,
                                 const std::string &body, const std::string &content_type) const
  {
    httplib::Client cli(base_url_);
    cli.set_connection_timeout(5, 0);
    cli.set_read_timeout(120, 0);
    cli.set_write_timeout(120, 0);

    httplib::Headers headers;
    if (!token_.empty())
      headers.emplace("Authorization", "Bearer " + token_);
    const std::string ct = content_type.empty() ? "application/json" : content_type;

    httplib::Result res = [&]() -> httplib::Result
    {
      if (method == "GET")
        return cli.Get(path, headers);
      if (method == "POST")
        return cli.Post(path, headers, body, ct);
      if (method == "PUT")
        return cli.Put(path, headers, body, ct);
      if (method == "DELETE")
        return cli.Delete(path, headers);
      throw ApiError(0, "invalid_method", "Phuong thuc HTTP khong ho tro: " + method);
    }();

    if (!res)
    {
      throw ApiError(0, "network_error",
                     "Khong ket noi duoc toi server " + base_url_ + " (" +
                         httplib::to_string(res.error()) + ").");
    }
    ApiResponse out;
    out.status = res->status;
    out.body = res->body;
    for (const auto &h : res->headers)
      out.headers.emplace(h.first, h.second);
    return out;
  }

  ApiResponse ApiClient::request_ok(const std::string &method, const std::string &path,
                                    const std::string &body, const std::string &content_type) const
  {
    ApiResponse r = request(method, path, body, content_type);
    if (is_success(r.status))
      return r;

    std::string code = "http_" + std::to_string(r.status);
    std::string message = "Server tra ve loi HTTP " + std::to_string(r.status) + ".";
    const auto j = nlohmann::json::parse(r.body, nullptr, /*allow_exceptions=*/false);
    if (j.is_object())
    {
      if (j.contains("error") && j["error"].is_string())
        code = j["error"].get<std::string>();
      if (j.contains("message") && j["message"].is_string())
        message = j["message"].get<std::string>();
    }
    throw ApiError(r.status, code, message);
  }

  nlohmann::json ApiClient::get_json(const std::string &path) const
  {
    const ApiResponse r = request_ok("GET", path);
    const auto j = nlohmann::json::parse(r.body, nullptr, false);
    if (j.is_discarded())
      throw ApiError(r.status, "invalid_response", "Phan hoi cua server khong phai JSON.");
    return j;
  }

  nlohmann::json ApiClient::post_json(const std::string &path, const nlohmann::json &body) const
  {
    const ApiResponse r = request_ok("POST", path, body.dump(), "application/json");
    if (r.body.empty())
      return nlohmann::json::object();
    const auto j = nlohmann::json::parse(r.body, nullptr, false);
    if (j.is_discarded())
      throw ApiError(r.status, "invalid_response", "Phan hoi cua server khong phai JSON.");
    return j;
  }

  std::string describe_api_error(const ApiError &e)
  {
    if (e.code() == "invalid_credentials")
      return "Sai ten dang nhap hoac mat khau.";
    if (e.code() == "duplicate_username")
      return "Ten dang nhap da ton tai.";
    if (e.http_status() == 401)
      return "Phien dang nhap khong hop le hoac da het han. Hay dang nhap lai.";
    return e.what();
  }

} // namespace client