#pragma once

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <optional>
#include <thread>

#include "db.h"

namespace server_cleanup {

// Giu link them mot thoi gian sau khi het han de GET /s/{id} van tra 410
// (het han) thay vi 404 (khong ton tai).
inline constexpr std::int64_t kDefaultGraceSeconds = 24 * 60 * 60;
inline constexpr std::int64_t kDefaultIntervalSeconds = 60;

// Xoa cac link co expires_at + grace_seconds <= now. Moi link deu co
// expires_at nen link da huy hoac het luot cung duoc don theo quy tac nay.
// Khong dong toi ghi chu, blob va thu E2E (chung khong co thoi han).
// Tra ve so link da xoa, std::nullopt neu loi CSDL.
std::optional<std::int64_t> delete_expired_shares(server_db::Database& db,
                                                  std::int64_t now,
                                                  std::int64_t grace_seconds);

// Luong nen: don mot lan ngay khi start(), sau do lap lai moi interval.
// Database phai song lau hon doi tuong nay.
class ExpirationCleaner {
 public:
  ExpirationCleaner(server_db::Database& db, std::chrono::milliseconds interval,
                    std::int64_t grace_seconds);
  ~ExpirationCleaner();

  ExpirationCleaner(const ExpirationCleaner&) = delete;
  ExpirationCleaner& operator=(const ExpirationCleaner&) = delete;

  void start();
  // Danh thuc va cho luong nen ket thuc, khong phai doi het interval.
  void stop();

 private:
  void run();

  server_db::Database& db_;
  const std::chrono::milliseconds interval_;
  const std::int64_t grace_seconds_;

  std::mutex mutex_;
  std::condition_variable wake_;
  bool stop_requested_ = false;
  std::thread worker_;
};

}  // namespace server_cleanup
