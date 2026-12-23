#include "session_store.h"

#include <fstream>
#include <nlohmann/json.hpp>
#include <sstream>

#include "client_error.h"
#include "env_util.h"

namespace client {
namespace fs = std::filesystem;
using json = nlohmann::json;

fs::path SessionStore::default_path() {
  const std::string home = env_get("LAB02_HOME");
  if (!home.empty()) return fs::path(home) / "session.json";
#ifdef _WIN32
  std::string base = env_get("APPDATA");
  if (base.empty()) base = env_get("USERPROFILE");
  return fs::path(base.empty() ? "." : base) / "lab02" / "session.json";
#else
  const std::string h = env_get("HOME");
  return fs::path(h.empty() ? "." : h) / ".lab02" / "session.json";
#endif
}

namespace {

std::string need_string(const json& j, const char* key) {
  auto it = j.find(key);
  if (it == j.end() || !it->is_string()) {
    throw ClientError(std::string("Tep phien bi hong (thieu truong ") + key +
                      "). Hay dang nhap lai.");
  }
  return it->get<std::string>();
}

std::uint32_t need_u32(const json& j, const char* key) {
  auto it = j.find(key);
  if (it == j.end() || !it->is_number_unsigned()) {
    throw ClientError(std::string("Tep phien bi hong (thieu truong ") + key +
                      "). Hay dang nhap lai.");
  }
  return it->get<std::uint32_t>();
}

}  // namespace

std::optional<Session> SessionStore::load() const {
  std::error_code ec;
  if (!fs::exists(path_, ec)) return std::nullopt;

  std::ifstream in(path_, std::ios::binary);
  if (!in) throw ClientError("Khong doc duoc tep phien: " + path_.string());
  std::stringstream ss;
  ss << in.rdbuf();

  const json j = json::parse(ss.str(), nullptr, /*allow_exceptions=*/false);
  if (!j.is_object()) throw ClientError("Tep phien bi hong. Hay dang nhap lai.");

  Session s;
  s.server_url = need_string(j, "server");
  s.username = need_string(j, "username");
  s.user_id = need_string(j, "user_id");
  s.token = need_string(j, "token");
  s.salt = need_string(j, "salt");
  s.kdf_m_kib = need_u32(j, "kdf_m_kib");
  s.kdf_t = need_u32(j, "kdf_t");
  s.kdf_p = need_u32(j, "kdf_p");
  s.wrapped_uk = need_string(j, "wrapped_uk");
  s.wrapped_private_key = need_string(j, "wrapped_private_key");
  return s;
}

void SessionStore::save(const Session& s) const {
  std::error_code ec;
  const fs::path dir = path_.parent_path();
  if (!dir.empty()) {
    if (fs::create_directories(dir, ec)) {
      fs::permissions(dir, fs::perms::owner_all, fs::perm_options::replace, ec);  // 0700 cho thu muc moi
    }
    ec.clear();
  }

  const json j = {{"version", 1},
                  {"server", s.server_url},
                  {"username", s.username},
                  {"user_id", s.user_id},
                  {"token", s.token},
                  {"salt", s.salt},
                  {"kdf_m_kib", s.kdf_m_kib},
                  {"kdf_t", s.kdf_t},
                  {"kdf_p", s.kdf_p},
                  {"wrapped_uk", s.wrapped_uk},
                  {"wrapped_private_key", s.wrapped_private_key}};

  // Tao tep tam rong, dat quyen 0600 TRUOC khi ghi token vao, roi doi ten de ghi de nguyen tu.
  const fs::path tmp = path_.string() + ".tmp";
  {
    std::ofstream create(tmp, std::ios::binary | std::ios::trunc);
    if (!create) throw ClientError("Khong ghi duoc tep phien: " + tmp.string());
  }
  fs::permissions(tmp, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace, ec);
  ec.clear();
  {
    std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
    out << j.dump(2);
    out.flush();
    if (!out) throw ClientError("Khong ghi duoc tep phien: " + tmp.string());
  }
  fs::rename(tmp, path_, ec);
  if (ec) throw ClientError("Khong luu duoc tep phien: " + ec.message());
}

bool SessionStore::clear() const {
  std::error_code ec;
  return fs::remove(path_, ec);
}

}  // namespace client
