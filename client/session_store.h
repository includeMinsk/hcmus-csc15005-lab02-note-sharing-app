// session_store.h - Luu phien dang nhap giua cac lan chay CLI.
//
// Tep phien CHI chua: token JWT, thong tin dinh danh, salt/tham so KDF, va hai khoi khoa
// DA BOC (wrapped_uk, wrapped_private_key). KHONG chua mat khau, MK, KEK, UK hay khoa
// rieng dang ro: de dung khoa, moi lenh hoi lai mat khau roi mo khoa trong RAM.
// Tep duoc tao voi quyen chi chu so huu doc/ghi (POSIX 0600).
#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>

namespace client {

struct Session {
  std::string server_url;
  std::string username;
  std::string user_id;
  std::string token;
  std::string salt;  // base64url, lay tu server luc dang nhap
  std::uint32_t kdf_m_kib = 0;
  std::uint32_t kdf_t = 0;
  std::uint32_t kdf_p = 0;
  std::string wrapped_uk;           // base64url
  std::string wrapped_private_key;  // base64url
};

class SessionStore {
 public:
  explicit SessionStore(std::filesystem::path file) : path_(std::move(file)) {}

  // $LAB02_HOME/session.json, hoac ~/.lab02/session.json (Windows: %APPDATA%\lab02\session.json).
  static std::filesystem::path default_path();

  const std::filesystem::path& path() const { return path_; }

  // Khong co tep -> nullopt. Tep hong/thieu truong -> nem ClientError.
  std::optional<Session> load() const;
  void save(const Session& s) const;
  // true neu da xoa mot tep ton tai.
  bool clear() const;

 private:
  std::filesystem::path path_;
};

}  // namespace client
