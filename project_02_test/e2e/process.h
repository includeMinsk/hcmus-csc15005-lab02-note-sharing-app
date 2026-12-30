// process.h - Chay server va client that nhu mot tien trinh rieng (dung cho test dau-cuoi).
#pragma once

#include <filesystem>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace e2e {

using Env = std::map<std::string, std::string>;

// Tien trinh con. stdin rong; stdout va stderr ghi noi vao hai tep.
// Huy doi tuong khi tien trinh con chay thi tien trinh bi dung.
class Process {
 public:
  // args va gia tri trong env la UTF-8. env ghi de len moi truong hien tai.
  Process(const std::filesystem::path& exe, const std::vector<std::string>& args, const Env& env,
          const std::filesystem::path& cwd, const std::filesystem::path& out,
          const std::filesystem::path& err);
  ~Process();

  Process(const Process&) = delete;
  Process& operator=(const Process&) = delete;

  // Cho ket thuc, tra ve ma thoat. Qua thoi han thi dung tien trinh va nem std::runtime_error.
  int wait(int timeout_ms);
  void kill();

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace e2e
