#include <gtest/gtest.h>

#include <filesystem>
#include <string>

#include "crypto/crypto.h"
#include "db.h"
#include "validation.h"

namespace {

int exec_sql(server_db::Database& db, const char* sql) {
  return db.with_db([sql](sqlite3* conn) {
    char* err = nullptr;
    int rc = sqlite3_exec(conn, sql, nullptr, nullptr, &err);
    if (err) sqlite3_free(err);
    return rc;
  });
}

int count_rows(server_db::Database& db, const char* sql) {
  return db.with_db([sql](sqlite3* conn) {
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(conn, sql, -1, &stmt, nullptr) != SQLITE_OK) return -1;
    int count = -1;
    if (sqlite3_step(stmt) == SQLITE_ROW) count = sqlite3_column_int(stmt, 0);
    sqlite3_finalize(stmt);
    return count;
  });
}

}  // namespace

TEST(ValidationTest, CanonicalIdChecks) {
  // Hop le: 16 byte 0 -> 22 ky tu 'A'
  EXPECT_TRUE(server_util::is_valid_canonical_id("AAAAAAAAAAAAAAAAAAAAAA"));
  // Hop le: sinh ngau nhien tu crypto
  EXPECT_TRUE(server_util::is_valid_canonical_id(
      crypto::base64url_encode(crypto::random_bytes(16))));

  // Sai do dai
  EXPECT_FALSE(server_util::is_valid_canonical_id("AAAAAAAAAAAAAAAAAAAAA"));   // 21
  EXPECT_FALSE(server_util::is_valid_canonical_id("AAAAAAAAAAAAAAAAAAAAAAA")); // 23
  // Co ky tu dem '=' hoac ky tu ngoai bang base64url
  EXPECT_FALSE(server_util::is_valid_canonical_id("AAAAAAAAAAAAAAAAAAAA=="));
  EXPECT_FALSE(server_util::is_valid_canonical_id("AAAAAAAAAAAAAAAAAAAA+A"));
  EXPECT_FALSE(server_util::is_valid_canonical_id("../aaaaaaaaaaaaaaaaa"));
  // Khong canonical: 16 byte thi ky tu cuoi chi co the la A, Q, g, w
  EXPECT_FALSE(server_util::is_valid_canonical_id("AAAAAAAAAAAAAAAAAAAAAB"));
}

TEST(DatabaseTest, IdempotentOpenAndBlobPathCaseSafety) {
  const auto tmp_dir = std::filesystem::temp_directory_path() / "noteshare_a1_test";
  std::error_code ec;
  std::filesystem::remove_all(tmp_dir, ec);
  const std::string db_path = (tmp_dir / "test.db").string();
  const std::string blob_dir = (tmp_dir / "blobs").string();

  std::string err;
  {
    server_db::Database db1;
    ASSERT_TRUE(db1.open(db_path, blob_dir, err)) << err;
    EXPECT_TRUE(db1.ping());
  }
  {
    // Mo lai lan 2 khong loi
    server_db::Database db2;
    ASSERT_TRUE(db2.open(db_path, blob_dir, err)) << err;

    // Hai ID chi khac hoa/thuong phai ra 2 duong dan file khac nhau (an toan NTFS)
    const std::string id1 = "AbCDEFGHIJKLMNOPQRSTUA";
    const std::string id2 = "aBcDEFGHIJKLMNOPQRSTUA";
    ASSERT_TRUE(server_util::is_valid_canonical_id(id1));
    ASSERT_TRUE(server_util::is_valid_canonical_id(id2));
    auto p1 = db2.blob_path_for(id1);
    auto p2 = db2.blob_path_for(id2);
    ASSERT_TRUE(p1.has_value() && p2.has_value());
    EXPECT_NE(*p1, *p2);

    // ID sai -> nullopt
    EXPECT_FALSE(db2.blob_path_for("../etc/passwd").has_value());
    EXPECT_FALSE(db2.blob_path_for("AAAAAAAAAAAAAAAAAAAAAB").has_value());
  }  // db2 dong ket noi tai day

  std::filesystem::remove_all(tmp_dir, ec);
  EXPECT_FALSE(ec) << ec.message();
}

TEST(DatabaseTest, ForeignKeyCascadeDelete) {
  const auto tmp_dir = std::filesystem::temp_directory_path() / "noteshare_a1_fk";
  std::error_code ec;
  std::filesystem::remove_all(tmp_dir, ec);

  {
    server_db::Database db;
    std::string err;
    ASSERT_TRUE(db.open((tmp_dir / "test.db").string(), (tmp_dir / "blobs").string(), err))
        << err;

    const char* insert_sql = R"sql(
      INSERT INTO users(id, username, salt, kdf_m_kib, kdf_t, kdf_p, auth_hash,
                        server_salt, server_kdf_m_kib, server_kdf_t, server_kdf_p,
                        public_key, wrapped_uk, wrapped_private_key, created_at)
      VALUES ('u1', 'alice', 's', 65536, 3, 1, 'h', 'ss', 19456, 2, 1, 'pk', 'uk', 'pr', 1);

      INSERT INTO notes(id, owner_id, enc_name, wrapped_nk, size_bytes, blob_path, created_at)
      VALUES ('n1', 'u1', 'en', 'nk', 10, 'p.bin', 1);

      INSERT INTO shares(id, note_id, expires_at, max_views, created_at)
      VALUES ('s1', 'n1', 9999999999, 0, 1);

      INSERT INTO e2e_msgs(id, note_id, sender_id, recipient_id, eph_pk, wrapped_nk, created_at)
      VALUES ('m1', 'n1', 'u1', 'u1', 'epk', 'wnk', 1);
    )sql";
    ASSERT_EQ(exec_sql(db, insert_sql), SQLITE_OK);

    // Xoa note -> shares va e2e_msgs bi xoa theo
    ASSERT_EQ(exec_sql(db, "DELETE FROM notes WHERE id = 'n1';"), SQLITE_OK);
    EXPECT_EQ(count_rows(db, "SELECT COUNT(*) FROM shares;"), 0);
    EXPECT_EQ(count_rows(db, "SELECT COUNT(*) FROM e2e_msgs;"), 0);

    // Them lai note roi xoa user -> notes bi xoa theo
    ASSERT_EQ(exec_sql(db,
        "INSERT INTO notes(id, owner_id, enc_name, wrapped_nk, size_bytes, blob_path, created_at)"
        " VALUES ('n2', 'u1', 'en', 'nk', 10, 'p2.bin', 1);"), SQLITE_OK);
    ASSERT_EQ(exec_sql(db, "DELETE FROM users WHERE id = 'u1';"), SQLITE_OK);
    EXPECT_EQ(count_rows(db, "SELECT COUNT(*) FROM notes;"), 0);
  }  // <-- db dong ket noi tai day

  std::filesystem::remove_all(tmp_dir, ec);
  EXPECT_FALSE(ec) << ec.message();
}