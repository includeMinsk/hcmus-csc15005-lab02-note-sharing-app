#include <gtest/gtest.h>
#include <httplib.h>
#include <sqlite3.h>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <thread>

#include "cleanup.h"
#include "crypto/crypto.h"
#include "db.h"
#include "notes_api.h"

namespace {

using namespace std::chrono_literals;

constexpr std::int64_t kNow = 1'000'000;
constexpr std::int64_t kGrace = 100;

class CleanupTest : public ::testing::Test {
 protected:
  void SetUp() override {
    temp_dir_ = std::filesystem::temp_directory_path() /
                ("noteshare_c3b_" + new_id());
    db_ = std::make_unique<server_db::Database>();
    std::string error;
    ASSERT_TRUE(db_->open((temp_dir_ / "test.db").string(),
                          (temp_dir_ / "blobs").string(), error))
        << error;
    note_id_ = new_id();
    exec("INSERT INTO users VALUES('u','alice','s',65536,3,1,'h','ss',19456,2,"
         "1,'pk','uk','pr',1);");
    exec("INSERT INTO notes VALUES('" + note_id_ +
         "','u','name','nk',4,'path',1);");
    exec("INSERT INTO e2e_msgs VALUES('m','" + note_id_ +
         "','u','u','eph','nk',1);");
    std::ofstream(*db_->blob_path_for(note_id_), std::ios::binary) << "blob";
  }

  void TearDown() override {
    db_.reset();
    std::error_code ec;
    std::filesystem::remove_all(temp_dir_, ec);
  }

  static std::string new_id() {
    return crypto::base64url_encode(crypto::random_bytes(16));
  }

  static std::int64_t unix_now() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
  }

  void exec(const std::string& sql) {
    const int rc = db_->with_db([&](sqlite3* conn) {
      return sqlite3_exec(conn, sql.c_str(), nullptr, nullptr, nullptr);
    });
    ASSERT_EQ(rc, SQLITE_OK) << sql;
  }

  std::string add_share(std::int64_t expires_at, int max_views = 0,
                        int used_views = 0, int revoked = 0) {
    const std::string id = new_id();
    exec("INSERT INTO shares(id, note_id, expires_at, max_views, used_views, "
         "revoked, created_at) VALUES('" +
         id + "','" + note_id_ + "'," + std::to_string(expires_at) + "," +
         std::to_string(max_views) + "," + std::to_string(used_views) + "," +
         std::to_string(revoked) + ",1);");
    return id;
  }

  int count(const std::string& from) {
    return db_->with_db([&](sqlite3* conn) {
      sqlite3_stmt* stmt = nullptr;
      const std::string sql = "SELECT COUNT(*) FROM " + from + ";";
      if (sqlite3_prepare_v2(conn, sql.c_str(), -1, &stmt, nullptr) !=
          SQLITE_OK) {
        return -1;
      }
      const int n =
          sqlite3_step(stmt) == SQLITE_ROW ? sqlite3_column_int(stmt, 0) : -1;
      sqlite3_finalize(stmt);
      return n;
    });
  }

  bool has_share(const std::string& id) {
    return count("shares WHERE id = '" + id + "'") == 1;
  }

  bool wait_until_deleted(const std::string& id) {
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    while (std::chrono::steady_clock::now() < deadline) {
      if (!has_share(id)) return true;
      std::this_thread::sleep_for(5ms);
    }
    return false;
  }

  std::filesystem::path temp_dir_;
  std::unique_ptr<server_db::Database> db_;
  std::string note_id_;
};

TEST_F(CleanupTest, DeletesOnlySharesPastGracePeriod) {
  const auto old_share = add_share(kNow - kGrace - 1);
  const auto at_limit = add_share(kNow - kGrace);
  const auto in_grace = add_share(kNow - kGrace + 1);
  const auto active = add_share(kNow + 1);

  EXPECT_EQ(server_cleanup::delete_expired_shares(*db_, kNow, kGrace), 2);
  EXPECT_FALSE(has_share(old_share));
  EXPECT_FALSE(has_share(at_limit));
  EXPECT_TRUE(has_share(in_grace));
  EXPECT_TRUE(has_share(active));

  EXPECT_EQ(server_cleanup::delete_expired_shares(*db_, kNow, kGrace), 0);
}

TEST_F(CleanupTest, RevokedAndExhaustedSharesFollowTheirExpiry) {
  const auto revoked = add_share(kNow + 1, 0, 0, 1);
  const auto exhausted = add_share(kNow + 1, 2, 2);

  EXPECT_EQ(server_cleanup::delete_expired_shares(*db_, kNow, kGrace), 0);
  EXPECT_EQ(server_cleanup::delete_expired_shares(*db_, kNow + kGrace + 1, kGrace), 2);
  EXPECT_FALSE(has_share(revoked));
  EXPECT_FALSE(has_share(exhausted));
}

TEST_F(CleanupTest, KeepsNoteBlobAndE2eMessage) {
  add_share(1);
  ASSERT_EQ(server_cleanup::delete_expired_shares(*db_, kNow, 0), 1);
  EXPECT_EQ(count("notes"), 1);
  EXPECT_EQ(count("e2e_msgs"), 1);
  EXPECT_TRUE(std::filesystem::exists(*db_->blob_path_for(note_id_)));
}

TEST_F(CleanupTest, ReportsDatabaseError) {
  exec("DROP TABLE shares;");
  EXPECT_FALSE(
      server_cleanup::delete_expired_shares(*db_, kNow, kGrace).has_value());
}

TEST_F(CleanupTest, WorkerCleansAtStartThenPeriodically) {
  const auto first = add_share(1);
  server_cleanup::ExpirationCleaner cleaner(*db_, 20ms, 0);
  cleaner.start();
  EXPECT_TRUE(wait_until_deleted(first));

  const auto second = add_share(1);
  const auto active = add_share(unix_now() + 3600);
  EXPECT_TRUE(wait_until_deleted(second));
  cleaner.stop();
  EXPECT_TRUE(has_share(active));
}

TEST_F(CleanupTest, StopDoesNotWaitForInterval) {
  const auto share = add_share(1);
  server_cleanup::ExpirationCleaner cleaner(*db_, 1h, 0);
  cleaner.start();
  ASSERT_TRUE(wait_until_deleted(share));

  const auto begin = std::chrono::steady_clock::now();
  cleaner.stop();
  cleaner.stop();  // goi lai van an toan
  EXPECT_LT(std::chrono::steady_clock::now() - begin, 5s);
}

TEST_F(CleanupTest, ExpiredLinkReturns410UntilCleanedThen404) {
  const auto now = unix_now();
  const auto share = add_share(now - 10);

  httplib::Server server;
  server_api::register_note_routes(server, *db_, nullptr);
  const int port = server.bind_to_any_port("127.0.0.1");
  ASSERT_GT(port, 0);
  std::thread server_thread([&] { server.listen_after_bind(); });
  server.wait_until_ready();
  httplib::Client client("127.0.0.1", port);
  const auto status = [&] {
    const auto res = client.Get("/s/" + share);
    return res ? res->status : -1;
  };

  EXPECT_EQ(status(), 410);
  EXPECT_EQ(server_cleanup::delete_expired_shares(*db_, now, 3600), 0);
  EXPECT_EQ(status(), 410);
  EXPECT_EQ(server_cleanup::delete_expired_shares(*db_, now, 0), 1);
  EXPECT_EQ(status(), 404);

  server.stop();
  server_thread.join();
}

}  // namespace
