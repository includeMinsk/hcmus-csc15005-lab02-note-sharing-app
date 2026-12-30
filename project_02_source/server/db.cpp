#include "db.h"

#include "validation.h"

namespace server_db {

Database::~Database() {
  std::lock_guard<std::mutex> lock(mutex_);
  if (db_ != nullptr) {
    sqlite3_close(db_);
    db_ = nullptr;
  }
}

bool Database::open(const std::string& db_path, const std::string& blob_dir,
                    std::string& error_out) {
  std::lock_guard<std::mutex> lock(mutex_);

  std::error_code ec;
  blob_dir_ = std::filesystem::path(blob_dir);
  std::filesystem::create_directories(blob_dir_, ec);
  if (ec) {
    error_out = "Khong tao duoc thu muc blob: " + ec.message();
    return false;
  }

  const auto db_parent = std::filesystem::path(db_path).parent_path();
  if (!db_parent.empty()) {
    std::filesystem::create_directories(db_parent, ec);
    if (ec) {
      error_out = "Khong tao duoc thu muc DB: " + ec.message();
      return false;
    }
  }

  if (sqlite3_open(db_path.c_str(), &db_) != SQLITE_OK) {
    error_out = db_ ? sqlite3_errmsg(db_) : "sqlite3_open failed";
    if (db_) {
      sqlite3_close(db_);
      db_ = nullptr;
    }
    return false;
  }

  if (!exec_unlocked("PRAGMA foreign_keys = ON;", error_out) ||
      !exec_unlocked("PRAGMA journal_mode = WAL;", error_out) ||
      !init_schema_unlocked(error_out)) {
    sqlite3_close(db_);
    db_ = nullptr;
    return false;
  }

  return true;
}

bool Database::exec_unlocked(const char* sql, std::string& error_out) {
  char* errmsg = nullptr;
  const int rc = sqlite3_exec(db_, sql, nullptr, nullptr, &errmsg);
  if (rc != SQLITE_OK) {
    error_out = errmsg ? errmsg : "sqlite3_exec failed";
    sqlite3_free(errmsg);
    return false;
  }
  return true;
}

bool Database::init_schema_unlocked(std::string& error_out) {
  // Quy uoc thoi gian: created_at / expires_at la Unix epoch GIAY (UTC).
  // Quy uoc max_views: 0 = khong gioi han so luot xem.
  // Luu y: ON DELETE CASCADE chi xoa dong trong DB, KHONG xoa file blob tren dia.
  static constexpr const char* kSchemaSql = R"sql(
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      username TEXT NOT NULL UNIQUE,
      salt TEXT NOT NULL,
      kdf_m_kib INTEGER NOT NULL,
      kdf_t INTEGER NOT NULL,
      kdf_p INTEGER NOT NULL,
      auth_hash TEXT NOT NULL,
      server_salt TEXT NOT NULL,
      server_kdf_m_kib INTEGER NOT NULL,
      server_kdf_t INTEGER NOT NULL,
      server_kdf_p INTEGER NOT NULL,
      public_key TEXT NOT NULL,
      wrapped_uk TEXT NOT NULL,
      wrapped_private_key TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS notes (
      id TEXT PRIMARY KEY,
      owner_id TEXT NOT NULL,
      enc_name TEXT NOT NULL,
      wrapped_nk TEXT NOT NULL,
      size_bytes INTEGER NOT NULL,
      blob_path TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS shares (
      id TEXT PRIMARY KEY,
      note_id TEXT NOT NULL,
      expires_at INTEGER NOT NULL,
      max_views INTEGER NOT NULL,
      used_views INTEGER NOT NULL DEFAULT 0,
      require_auth INTEGER NOT NULL DEFAULT 0,
      revoked INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      FOREIGN KEY (note_id) REFERENCES notes(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS e2e_msgs (
      id TEXT PRIMARY KEY,
      note_id TEXT NOT NULL,
      sender_id TEXT NOT NULL,
      recipient_id TEXT NOT NULL,
      eph_pk TEXT NOT NULL,
      wrapped_nk TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      FOREIGN KEY (note_id) REFERENCES notes(id) ON DELETE CASCADE,
      FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY (recipient_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_notes_owner ON notes(owner_id);
    CREATE INDEX IF NOT EXISTS idx_shares_note ON shares(note_id);
    CREATE INDEX IF NOT EXISTS idx_shares_expires ON shares(expires_at);
    CREATE INDEX IF NOT EXISTS idx_e2e_recipient ON e2e_msgs(recipient_id);
  )sql";

  if (!exec_unlocked(kSchemaSql, error_out)) {
    return false;
  }
  const std::string version_sql =
      "PRAGMA user_version = " + std::to_string(kSchemaVersion) + ";";
  return exec_unlocked(version_sql.c_str(), error_out);
}

bool Database::ping() {
  return with_db([](sqlite3* db) {
    if (db == nullptr) return false;
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db, "SELECT 1;", -1, &stmt, nullptr) != SQLITE_OK) {
      return false;
    }
    const int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return rc == SQLITE_ROW;
  });
}

std::optional<std::filesystem::path> Database::blob_path_for(
    std::string_view note_id) const {
  auto hex = server_util::canonical_id_to_lower_hex(note_id);
  if (!hex.has_value()) {
    return std::nullopt;
  }
  return blob_dir_ / (*hex + ".bin");
}

}  // namespace server_db