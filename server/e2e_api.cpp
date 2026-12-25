#include "e2e_api.h"

#include <sqlite3.h>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "crypto/crypto.h"
#include "validation.h"

namespace server_api {
namespace {

using json = nlohmann::json;

class Statement {
 public:
  Statement(sqlite3* db, const char* sql) {
    if (sqlite3_prepare_v2(db, sql, -1, &stmt_, nullptr) != SQLITE_OK) {
      stmt_ = nullptr;
    }
  }
  ~Statement() { sqlite3_finalize(stmt_); }
  Statement(const Statement&) = delete;
  Statement& operator=(const Statement&) = delete;

  sqlite3_stmt* get() const { return stmt_; }
  explicit operator bool() const { return stmt_ != nullptr; }

 private:
  sqlite3_stmt* stmt_ = nullptr;
};

void send_json(httplib::Response& res, int status, const json& body) {
  res.status = status;
  res.set_content(body.dump(), "application/json");
}

void send_error(httplib::Response& res, int status, const char* code,
                const char* message) {
  send_json(res, status, json{{"error", code}, {"message", message}});
}

std::optional<std::string> authenticate(const httplib::Request& req,
                                        httplib::Response& res,
                                        const Authenticator& authenticator) {
  if (!authenticator) {
    send_error(res, 401, "unauthorized", "Can dang nhap.");
    return std::nullopt;
  }
  auto user_id = authenticator(req);
  if (!user_id.has_value() || !server_util::is_valid_canonical_id(*user_id)) {
    send_error(res, 401, "unauthorized", "Can dang nhap bang JWT hop le.");
    return std::nullopt;
  }
  return user_id;
}

bool bind_text(sqlite3_stmt* stmt, int index, std::string_view value) {
  return sqlite3_bind_text(stmt, index, value.data(),
                           static_cast<int>(value.size()),
                           SQLITE_TRANSIENT) == SQLITE_OK;
}

std::string col_text(sqlite3_stmt* stmt, int column) {
  const auto* value = sqlite3_column_text(stmt, column);
  return value ? std::string(reinterpret_cast<const char*>(value))
               : std::string{};
}

std::int64_t unix_time_seconds() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

bool has_json_content_type(const httplib::Request& req) {
  const auto content_type = req.get_header_value("Content-Type");
  return content_type.rfind("application/json", 0) == 0;
}

// Dong bo quy tac username voi A2: 3..64 ky tu, chi gom [a-zA-Z0-9_.-].
bool is_valid_username(std::string_view u) {
  if (u.size() < 3 || u.size() > 64) return false;
  for (unsigned char c : u) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-';
    if (!ok) return false;
  }
  return true;
}

bool is_non_zero_public_key(std::string_view text) {
  auto decoded = server_util::decode_canonical_base64url(text);
  if (!decoded.has_value() || decoded->size() != crypto::kX25519KeySize) {
    return false;
  }
  const crypto::Bytes zero_key(crypto::kX25519KeySize, 0);
  return !crypto::constant_time_equal(*decoded, zero_key);
}

struct InboxItem {
  std::string id;
  std::string note_id;
  std::string sender;
  std::string eph_pk;
  std::string wrapped_nk;
  std::string name_enc;
  std::int64_t size = 0;
  std::int64_t created_at = 0;
};

json inbox_item_json(const InboxItem& item) {
  return json{{"id", item.id},
              {"note_id", item.note_id},
              {"sender", item.sender},
              {"eph_pk", item.eph_pk},
              {"wrapped_nk", item.wrapped_nk},
              {"name_enc", item.name_enc},
              {"size", item.size},
              {"created_at", item.created_at}};
}

}  // namespace

void register_e2e_routes(httplib::Server& server, server_db::Database& db,
                         Authenticator authenticator,
                         std::size_t max_blob_bytes) {
  // 1. Lay khoa cong khai X25519 cua nguoi dung theo username (G0 muc 6).
  // Khong tra san fingerprint de buoc client tu bam SHA-256 tu public_key tho.
  server.Get(R"(/api/users/([^/]+)/public-key)",
             [&db, authenticator](const httplib::Request& req,
                                  httplib::Response& res) {
               const auto caller_id = authenticate(req, res, authenticator);
               if (!caller_id) return;

               const std::string username = req.matches[1].str();
               if (!is_valid_username(username)) {
                 send_error(res, 400, "invalid_username",
                            "username khong hop le.");
                 return;
               }

               enum class LookupStatus {
                 kOk,
                 kNotFound,
                 kInvalidStoredKey,
                 kDbError
               };
               std::string target_user_id;
               std::string target_username;
               std::string public_key;

               const auto status = db.with_db([&](sqlite3* conn) {
                 Statement stmt(
                     conn,
                     "SELECT id, username, public_key FROM users "
                     "WHERE username = ?1;");
                 if (!stmt || !bind_text(stmt.get(), 1, username)) {
                   return LookupStatus::kDbError;
                 }
                 const int rc = sqlite3_step(stmt.get());
                 if (rc == SQLITE_DONE) return LookupStatus::kNotFound;
                 if (rc != SQLITE_ROW) return LookupStatus::kDbError;

                 target_user_id = col_text(stmt.get(), 0);
                 target_username = col_text(stmt.get(), 1);
                 public_key = col_text(stmt.get(), 2);
                 if (!server_util::is_valid_canonical_id(target_user_id) ||
                     !server_util::is_valid_public_key(public_key)) {
                   return LookupStatus::kInvalidStoredKey;
                 }
                 return LookupStatus::kOk;
               });

               switch (status) {
                 case LookupStatus::kOk:
                   send_json(res, 200,
                             json{{"user_id", target_user_id},
                                  {"username", target_username},
                                  {"public_key", public_key}});
                   break;
                 case LookupStatus::kNotFound:
                   send_error(res, 404, "not_found",
                              "Khong tim thay nguoi dung.");
                   break;
                 case LookupStatus::kInvalidStoredKey:
                   send_error(res, 500, "invalid_stored_key",
                              "Khoa cong khai trong co so du lieu khong hop le.");
                   break;
                 case LookupStatus::kDbError:
                   send_error(res, 500, "database_error",
                              "Khong truy van duoc khoa cong khai.");
                   break;
               }
             });

  // 2. Gui goi chia se dau-cuoi (G0-chot-quyet-dinh-v2 muc 4).
  server.Post("/api/e2e/send", [&db, authenticator](const httplib::Request& req,
                                                    httplib::Response& res) {
    const auto sender_id = authenticate(req, res, authenticator);
    if (!sender_id) return;
    if (!has_json_content_type(req)) {
      send_error(res, 415, "unsupported_media_type",
                 "Goi E2E phai co Content-Type application/json.");
      return;
    }

    const json body = json::parse(req.body, nullptr, false);
    if (body.is_discarded() || !body.is_object() ||
        !body.contains("id") || !body["id"].is_string() ||
        !body.contains("note_id") || !body["note_id"].is_string() ||
        !body.contains("recipient") || !body["recipient"].is_string() ||
        !body.contains("eph_pk") || !body["eph_pk"].is_string() ||
        !body.contains("wrapped_nk") || !body["wrapped_nk"].is_string()) {
      send_error(
          res, 400, "invalid_request",
          "Can cung cap id, note_id, recipient, eph_pk va wrapped_nk dang chuoi.");
      return;
    }

    const std::string msg_id = body["id"].get<std::string>();
    const std::string note_id = body["note_id"].get<std::string>();
    const std::string recipient = body["recipient"].get<std::string>();
    const std::string eph_pk = body["eph_pk"].get<std::string>();
    const std::string wrapped_nk = body["wrapped_nk"].get<std::string>();

    if (!server_util::is_valid_canonical_id(msg_id)) {
      send_error(res, 400, "invalid_id", "msg_id khong dung dinh dang.");
      return;
    }
    if (!server_util::is_valid_canonical_id(note_id)) {
      send_error(res, 400, "invalid_id", "note_id khong dung dinh dang.");
      return;
    }
    if (!is_valid_username(recipient)) {
      send_error(res, 400, "invalid_username",
                 "recipient username khong hop le.");
      return;
    }
    if (!is_non_zero_public_key(eph_pk)) {
      send_error(res, 400, "invalid_public_key", "eph_pk khong hop le.");
      return;
    }
    if (!server_util::is_valid_wrapped_key(wrapped_nk)) {
      send_error(res, 400, "invalid_wrapped_key", "wrapped_nk khong hop le.");
      return;
    }

    enum class SendResult {
      kOk,
      kNoteNotFound,
      kRecipientNotFound,
      kDuplicateId,
      kDbError
    };
    const std::int64_t created_at = unix_time_seconds();

    const auto result = db.with_db([&](sqlite3* conn) {
      // Chi cho phep gui ghi chu thuoc ve nguoi goi va da tai blob day du (size_bytes >= 0).
      // Neu ghi chu khong ton tai hoac cua nguoi khac -> tra 404 (chong IDOR, khong lo su ton tai).
      {
        Statement note_stmt(
            conn,
            "SELECT 1 FROM notes "
            "WHERE id = ?1 AND owner_id = ?2 AND size_bytes >= 0;");
        if (!note_stmt || !bind_text(note_stmt.get(), 1, note_id) ||
            !bind_text(note_stmt.get(), 2, *sender_id)) {
          return SendResult::kDbError;
        }
        const int rc = sqlite3_step(note_stmt.get());
        if (rc == SQLITE_DONE) return SendResult::kNoteNotFound;
        if (rc != SQLITE_ROW) return SendResult::kDbError;
      }

      std::string recipient_id;
      {
        Statement user_stmt(conn, "SELECT id FROM users WHERE username = ?1;");
        if (!user_stmt || !bind_text(user_stmt.get(), 1, recipient)) {
          return SendResult::kDbError;
        }
        const int rc = sqlite3_step(user_stmt.get());
        if (rc == SQLITE_DONE) return SendResult::kRecipientNotFound;
        if (rc != SQLITE_ROW) return SendResult::kDbError;
        recipient_id = col_text(user_stmt.get(), 0);
      }

      Statement ins_stmt(
          conn,
          "INSERT INTO e2e_msgs(id, note_id, sender_id, recipient_id, "
          "eph_pk, wrapped_nk, created_at) "
          "VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7);");
      if (!ins_stmt || !bind_text(ins_stmt.get(), 1, msg_id) ||
          !bind_text(ins_stmt.get(), 2, note_id) ||
          !bind_text(ins_stmt.get(), 3, *sender_id) ||
          !bind_text(ins_stmt.get(), 4, recipient_id) ||
          !bind_text(ins_stmt.get(), 5, eph_pk) ||
          !bind_text(ins_stmt.get(), 6, wrapped_nk) ||
          sqlite3_bind_int64(ins_stmt.get(), 7, created_at) != SQLITE_OK) {
        return SendResult::kDbError;
      }

      const int rc = sqlite3_step(ins_stmt.get());
      const int ext_rc = sqlite3_extended_errcode(conn);
      if (ext_rc == SQLITE_CONSTRAINT_PRIMARYKEY ||
          ext_rc == SQLITE_CONSTRAINT_UNIQUE) {
        return SendResult::kDuplicateId;
      }
      if (rc == SQLITE_CONSTRAINT) {
        // Vi du sender_id khong con ton tai do vi pham khoa ngoai.
        return SendResult::kDbError;
      }
      if (rc != SQLITE_DONE) return SendResult::kDbError;
      return SendResult::kOk;
    });

    switch (result) {
      case SendResult::kOk:
        send_json(res, 201,
                  json{{"id", msg_id},
                       {"note_id", note_id},
                       {"recipient", recipient},
                       {"created_at", created_at}});
        break;
      case SendResult::kNoteNotFound:
        send_error(res, 404, "not_found", "Khong tim thay ghi chu.");
        break;
      case SendResult::kRecipientNotFound:
        send_error(res, 404, "recipient_not_found",
                   "Khong tim thay nguoi nhan.");
        break;
      case SendResult::kDuplicateId:
        send_error(res, 409, "duplicate_id", "msg_id da ton tai.");
        break;
      case SendResult::kDbError:
        send_error(res, 500, "database_error", "Khong luu duoc goi E2E.");
        break;
    }
  });

  // 3. Xem hop thu nhan E2E cua nguoi goi (G0-chot-quyet-dinh-v2 muc 4).
  server.Get("/api/e2e/inbox", [&db, authenticator](const httplib::Request& req,
                                                    httplib::Response& res) {
    const auto recipient_id = authenticate(req, res, authenticator);
    if (!recipient_id) return;

    const auto items = db.with_db(
        [&](sqlite3* conn) -> std::optional<std::vector<InboxItem>> {
          std::vector<InboxItem> list;
          Statement stmt(
              conn,
              "SELECT m.id, m.note_id, u.username, m.eph_pk, m.wrapped_nk, "
              "n.enc_name, n.size_bytes, m.created_at "
              "FROM e2e_msgs m "
              "JOIN users u ON u.id = m.sender_id "
              "JOIN notes n ON n.id = m.note_id "
              "WHERE m.recipient_id = ?1 AND n.size_bytes >= 0 "
              "ORDER BY m.created_at DESC, m.id ASC;");
          if (!stmt || !bind_text(stmt.get(), 1, *recipient_id)) {
            return std::nullopt;
          }

          int rc = SQLITE_OK;
          while ((rc = sqlite3_step(stmt.get())) == SQLITE_ROW) {
            list.push_back(InboxItem{col_text(stmt.get(), 0),
                                     col_text(stmt.get(), 1),
                                     col_text(stmt.get(), 2),
                                     col_text(stmt.get(), 3),
                                     col_text(stmt.get(), 4),
                                     col_text(stmt.get(), 5),
                                     sqlite3_column_int64(stmt.get(), 6),
                                     sqlite3_column_int64(stmt.get(), 7)});
          }
          if (rc != SQLITE_DONE) return std::nullopt;
          return list;
        });

    if (!items.has_value()) {
      send_error(res, 500, "database_error",
                 "Khong truy van duoc hop thu E2E.");
      return;
    }

    json arr = json::array();
    for (const auto& item : *items) {
      arr.push_back(inbox_item_json(item));
    }
    send_json(res, 200, json{{"messages", std::move(arr)}});
  });

  // 4. Tai blob ma hoa cua mot goi E2E trong hop thu nhan (G0-chot-quyet-dinh-v2 muc 4).
  // Neu goi khong ton tai hoac khong phai cua nguoi goi -> tra 404 (khong tra 403).
  server.Get(R"(/api/e2e/inbox/([^/]+)/blob)",
             [&db, authenticator, max_blob_bytes](const httplib::Request& req,
                                                  httplib::Response& res) {
               const auto recipient_id = authenticate(req, res, authenticator);
               if (!recipient_id) return;

               const std::string msg_id = req.matches[1].str();
               if (!server_util::is_valid_canonical_id(msg_id)) {
                 send_error(res, 400, "invalid_id",
                            "msg_id khong dung dinh dang.");
                 return;
               }

               enum class LookupStatus { kOk, kNotFound, kDbError };
               std::string note_id;
               std::int64_t size_bytes = -1;

               const auto status =
                   db.with_db([&](sqlite3* conn) {
                     Statement stmt(
                         conn,
                         "SELECT n.id, n.size_bytes "
                         "FROM e2e_msgs m "
                         "JOIN notes n ON n.id = m.note_id "
                         "WHERE m.id = ?1 AND m.recipient_id = ?2 "
                         "AND n.size_bytes >= 0;");
                     if (!stmt || !bind_text(stmt.get(), 1, msg_id) ||
                         !bind_text(stmt.get(), 2, *recipient_id)) {
                       return LookupStatus::kDbError;
                     }
                     const int rc = sqlite3_step(stmt.get());
                     if (rc == SQLITE_DONE) return LookupStatus::kNotFound;
                     if (rc != SQLITE_ROW) return LookupStatus::kDbError;
                     note_id = col_text(stmt.get(), 0);
                     size_bytes = sqlite3_column_int64(stmt.get(), 1);
                     return LookupStatus::kOk;
                   });

               if (status == LookupStatus::kDbError) {
                 send_error(res, 500, "database_error",
                            "Khong truy van duoc goi chia se E2E.");
                 return;
               }
               if (status == LookupStatus::kNotFound) {
                 send_error(res, 404, "not_found",
                            "Khong tim thay goi chia se E2E.");
                 return;
               }

               const auto path = db.blob_path_for(note_id);
               if (!path.has_value()) {
                 send_error(res, 500, "blob_path_error",
                            "Duong dan blob khong hop le.");
                 return;
               }

               std::error_code ec;
               const auto file_size = std::filesystem::file_size(*path, ec);
               if (ec || file_size > max_blob_bytes ||
                   file_size != static_cast<std::uintmax_t>(size_bytes)) {
                 send_error(res, 404, "blob_not_found",
                            "Khong tim thay blob day du.");
                 return;
               }

               std::ifstream in(*path, std::ios::binary);
               if (!in) {
                 send_error(res, 404, "blob_not_found", "Khong tim thay blob.");
                 return;
               }
               std::string bytes((std::istreambuf_iterator<char>(in)),
                                 std::istreambuf_iterator<char>());
               if (bytes.size() != file_size) {
                 send_error(res, 500, "blob_read_error",
                            "Khong doc duoc blob day du.");
                 return;
               }
               res.set_content(std::move(bytes), "application/octet-stream");
             });
}

}  // namespace server_api
