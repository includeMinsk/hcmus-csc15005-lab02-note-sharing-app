// prompt.h - Doc mat khau an toan tu nguoi dung.
#pragma once

#include <string>
#include <string_view>

#include "crypto/types.h"

namespace client {

// Chuoi nhay cam, tu xoa khi huy. Chi di chuyen.
class SecretString {
 public:
  SecretString() = default;
  explicit SecretString(std::string s) : s_(std::move(s)) {}
  SecretString(const SecretString&) = delete;
  SecretString& operator=(const SecretString&) = delete;
  SecretString(SecretString&& o) noexcept : s_(std::move(o.s_)) { o.s_.clear(); }
  SecretString& operator=(SecretString&& o) noexcept {
    if (this != &o) {
      wipe();
      s_ = std::move(o.s_);
      o.s_.clear();
    }
    return *this;
  }
  ~SecretString() { wipe(); }

  std::string_view view() const { return s_; }
  bool empty() const { return s_.empty(); }
  void wipe() noexcept {
    if (!s_.empty()) crypto::secure_wipe(&s_[0], s_.size());
    s_.clear();
  }

 private:
  std::string s_;
};

// true neu stdin la terminal (se tat hien ky tu khi go mat khau).
bool stdin_is_interactive();

// Thu tu: bien moi truong LAB02_PASSWORD (cho kich ban/test) -> terminal khong hien ky tu
// -> doc mot dong tu stdin (khi bi pipe). Loi nhac in ra stderr. Khong tra ve ky tu xuong dong.
SecretString read_password(const std::string& prompt);

}  // namespace client
