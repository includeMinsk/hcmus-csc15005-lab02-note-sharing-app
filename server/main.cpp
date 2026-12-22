#include <httplib.h>
#include <sqlite3.h>

#include <cstdlib>
#include <exception>
#include <iostream>
#include <nlohmann/json.hpp>
#include <string>

#include "auth.h"
#include "crypto/toolchain.h"
#include "db.h"

namespace {

using json = nlohmann::json;

std::string env_or(const char* name, const char* fallback) {
  const char* val = std::getenv(name);
  return (val && val[0] != '\0') ? std::string(val) : std::string(fallback);
}

bool parse_port(const std::string& raw, int& out_port) {
  try {
    std::size_t idx = 0;
    const int port = std::stoi(raw, &idx);
    if (idx != raw.size() || port < 1 || port > 65535) {
      return false;
    }
    out_port = port;
    return true;
  } catch (const std::exception&) {
    return false;
  }
}

void send_json(httplib::Response& res, int status, const json& body) {
  res.status = status;
  res.set_content(body.dump(), "application/json");
}

void send_error(httplib::Response& res, int status, const std::string& code,
                const std::string& message) {
  send_json(res, status, json{{"error", code}, {"message", message}});
}

}  // namespace

int main() {
  const std::string host = env_or("SERVER_HOST", "127.0.0.1");
  const std::string port_str = env_or("SERVER_PORT", "8080");
  int port = 8080;
  if (!parse_port(port_str, port)) {
    std::cerr << "SERVER_PORT khong hop le: " << port_str
              << " (phai trong khoang 1..65535)\n";
    return 1;
  }

  const std::string db_path = env_or("DB_PATH", "data/notes.db");
  const std::string blob_dir = env_or("BLOB_DIR", "data/blobs");
  const std::string pepper = env_or("SERVER_PEPPER", "");
  const std::string jwt_secret = env_or("JWT_SECRET", "");
  if (pepper.empty() || jwt_secret.size() < 32) {
    std::cerr
        << "Can dat bien moi truong SERVER_PEPPER va JWT_SECRET (>= 32 byte).\n";
    return 1;
  }

  server_db::Database db;
  std::string err;
  if (!db.open(db_path, blob_dir, err)) {
    std::cerr << "Loi khoi tao SQLite: " << err << "\n";
    return 1;
  }

  httplib::Server svr;
  // 51 MiB de du cho file goc 50 MiB + header 17 byte + 16 byte tag moi khoi 64 KiB (~13 KB).
  svr.set_payload_max_length(51ULL * 1024ULL * 1024ULL);

  svr.Get("/health", [&db](const httplib::Request&, httplib::Response& res) {
    const bool ok = db.ping();
    send_json(res, ok ? 200 : 500,
              json{{"status", ok ? "ok" : "db_error"},
                   {"sqlite", sqlite3_libversion()},
                   {"openssl", crypto::openssl_version()}});
  });

  // A2: Dang ky /api/auth/salt, /api/auth/register, /api/auth/login
  server_auth::AuthService auth(db, {pepper, jwt_secret, 3600});
  auth.register_routes(svr);

  svr.set_error_handler([](const httplib::Request&, httplib::Response& res) {
    if (!res.body.empty()) return;
    if (res.status == 404) {
      send_error(res, 404, "not_found", "Endpoint khong ton tai.");
    } else if (res.status == 413) {
      send_error(res, 413, "payload_too_large",
                 "Du lieu vuot gioi han 51 MiB.");
    } else {
      send_error(res, res.status, "http_error", "Yeu cau khong hop le.");
    }
  });

  svr.set_exception_handler([](const httplib::Request&, httplib::Response& res,
                               std::exception_ptr) {
    send_error(res, 500, "internal_error", "Loi he thong phia server.");
  });

  std::cout << "server started | http://" << host << ":" << port
            << " | db=" << db_path << " | blobs=" << blob_dir
            << " | sqlite " << sqlite3_libversion() << " | "
            << crypto::openssl_version() << "\n";

  if (!svr.listen(host, port)) {
    std::cerr << "Khong bind duoc " << host << ":" << port << "\n";
    return 1;
  }
  return 0;
}