#include "cleanup.h"

#include <sqlite3.h>

#include <exception>
#include <iostream>

namespace server_cleanup {
namespace {

std::int64_t unix_time_seconds() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

}  // namespace

std::optional<std::int64_t> delete_expired_shares(server_db::Database& db,
                                                  std::int64_t now,
                                                  std::int64_t grace_seconds) {
  return db.with_db([&](sqlite3* conn) -> std::optional<std::int64_t> {
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(conn, "DELETE FROM shares WHERE expires_at <= ?1;",
                           -1, &stmt, nullptr) != SQLITE_OK) {
      return std::nullopt;
    }
    const bool ok =
        sqlite3_bind_int64(stmt, 1, now - grace_seconds) == SQLITE_OK &&
        sqlite3_step(stmt) == SQLITE_DONE;
    sqlite3_finalize(stmt);
    if (!ok) return std::nullopt;
    return sqlite3_changes(conn);
  });
}

ExpirationCleaner::ExpirationCleaner(server_db::Database& db,
                                     std::chrono::milliseconds interval,
                                     std::int64_t grace_seconds)
    : db_(db), interval_(interval), grace_seconds_(grace_seconds) {}

ExpirationCleaner::~ExpirationCleaner() { stop(); }

void ExpirationCleaner::start() {
  if (worker_.joinable()) return;
  stop_requested_ = false;
  worker_ = std::thread([this] { run(); });
}

void ExpirationCleaner::stop() {
  {
    std::lock_guard<std::mutex> lock(mutex_);
    stop_requested_ = true;
  }
  wake_.notify_all();
  if (worker_.joinable()) worker_.join();
}

void ExpirationCleaner::run() {
  std::unique_lock<std::mutex> lock(mutex_);
  while (!stop_requested_) {
    lock.unlock();
    // Ngoai le thoat khoi luong se lam sap ca server, nen chan lai o day;
    // lan don sau se thu lai.
    try {
      const auto deleted =
          delete_expired_shares(db_, unix_time_seconds(), grace_seconds_);
      if (!deleted) {
        std::cerr << "[cleanup] Loi CSDL khi xoa link het han.\n";
      } else if (*deleted > 0) {
        std::cout << "[cleanup] Da xoa " << *deleted << " link het han."
                  << std::endl;
      }
    } catch (const std::exception& e) {
      std::cerr << "[cleanup] " << e.what() << "\n";
    }
    lock.lock();
    wake_.wait_for(lock, interval_, [this] { return stop_requested_; });
  }
}

}  // namespace server_cleanup
