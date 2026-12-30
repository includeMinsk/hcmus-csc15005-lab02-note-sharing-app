#pragma once

#include <sqlite3.h>

#include <filesystem>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace server_db {

class Database {
 public:
  static constexpr int kSchemaVersion = 1;

  Database() = default;
  ~Database();

  Database(const Database&) = delete;
  Database& operator=(const Database&) = delete;

  // Mo 1 file SQLite duy nhat, bat foreign_keys + WAL, tao 4 bang va thu muc blob.
  // Luu y: cac module sau KHONG tu goi sqlite3_open them (PRAGMA foreign_keys chi co
  // hieu luc tren tung connection).
  bool open(const std::string& db_path, const std::string& blob_dir,
            std::string& error_out);

  // Kiem tra DB con hoat dong (phuc vu /health).
  bool ping();

  // Tao duong dan luu blob an toan tu note_id.
  // Tu kiem tra canonical ID va chuyen sang hex thuong 32 ky tu + ".bin"
  // de tranh va cham hoa/thuong tren Windows NTFS. Tra std::nullopt neu ID sai.
  std::optional<std::filesystem::path> blob_path_for(std::string_view note_id) const;

  // Ep khoa mutex khi thao tac voi sqlite3* (dung cho A2, C1, C3a, C3b, D2).
  template <typename Fn>
  decltype(auto) with_db(Fn&& fn) {
    std::lock_guard<std::mutex> lock(mutex_);
    return std::forward<Fn>(fn)(db_);
  }

 private:
  bool exec_unlocked(const char* sql, std::string& error_out);
  bool init_schema_unlocked(std::string& error_out);

  sqlite3* db_ = nullptr;
  std::filesystem::path blob_dir_;
  std::mutex mutex_;
};

}  // namespace server_db