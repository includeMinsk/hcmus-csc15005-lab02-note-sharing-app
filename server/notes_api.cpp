#include "notes_api.h"

#include <sqlite3.h>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "crypto/account.h"
#include "validation.h"

namespace server_api
{
    namespace
    {

        using json = nlohmann::json;

        class Statement
        {
        public:
            Statement(sqlite3 *db, const char *sql)
            {
                if (sqlite3_prepare_v2(db, sql, -1, &stmt_, nullptr) != SQLITE_OK)
                {
                    stmt_ = nullptr;
                }
            }
            ~Statement() { sqlite3_finalize(stmt_); }
            Statement(const Statement &) = delete;
            Statement &operator=(const Statement &) = delete;

            sqlite3_stmt *get() const { return stmt_; }
            explicit operator bool() const { return stmt_ != nullptr; }

        private:
            sqlite3_stmt *stmt_ = nullptr;
        };

        void send_json(httplib::Response &res, int status, const json &body)
        {
            res.status = status;
            res.set_content(body.dump(), "application/json");
        }

        void send_error(httplib::Response &res, int status, const char *code,
                        const char *message)
        {
            send_json(res, status, json{{"error", code}, {"message", message}});
        }

        std::optional<std::string> authenticate(const httplib::Request &req,
                                                httplib::Response &res,
                                                const Authenticator &authenticator)
        {
            if (!authenticator)
            {
                send_error(res, 401, "unauthorized", "Can dang nhap.");
                return std::nullopt;
            }
            auto user_id = authenticator(req);
            if (!user_id.has_value() ||
                !server_util::is_valid_canonical_id(*user_id))
            {
                send_error(res, 401, "unauthorized", "Can dang nhap bang JWT hop le.");
                return std::nullopt;
            }
            return user_id;
        }

        bool bind_text(sqlite3_stmt *stmt, int index, std::string_view value)
        {
            return sqlite3_bind_text(stmt, index, value.data(),
                                     static_cast<int>(value.size()), SQLITE_TRANSIENT) ==
                   SQLITE_OK;
        }

        std::int64_t unix_time_seconds()
        {
            return std::chrono::duration_cast<std::chrono::seconds>(
                       std::chrono::system_clock::now().time_since_epoch())
                .count();
        }

        struct Note
        {
            std::string id;
            std::string enc_name;
            std::string wrapped_nk;
            std::string blob_path;
            std::int64_t size_bytes = 0;
            std::int64_t created_at = 0;
        };

        std::optional<Note> find_note(sqlite3 *db, std::string_view id,
                                      std::string_view owner_id,
                                      bool require_uploaded_blob)
        {
            Statement stmt(
                db,
                "SELECT id, enc_name, wrapped_nk, blob_path, size_bytes, created_at "
                "FROM notes WHERE id = ?1 AND owner_id = ?2;");
            if (!stmt || !bind_text(stmt.get(), 1, id) ||
                !bind_text(stmt.get(), 2, owner_id) ||
                sqlite3_step(stmt.get()) != SQLITE_ROW)
            {
                return std::nullopt;
            }

            Note note;
            const auto text_at = [&stmt](int column)
            {
                const auto *value = sqlite3_column_text(stmt.get(), column);
                return value ? std::string(reinterpret_cast<const char *>(value))
                             : std::string{};
            };
            note.id = text_at(0);
            note.enc_name = text_at(1);
            note.wrapped_nk = text_at(2);
            note.blob_path = text_at(3);
            note.size_bytes = sqlite3_column_int64(stmt.get(), 4);
            note.created_at = sqlite3_column_int64(stmt.get(), 5);
            if (require_uploaded_blob && note.size_bytes < 0)
                return std::nullopt;
            return note;
        }

        json note_json(const Note &note)
        {
            return json{{"id", note.id},
                        {"enc_name", note.enc_name},
                        {"wrapped_nk", note.wrapped_nk},
                        {"size_bytes", note.size_bytes},
                        {"created_at", note.created_at}};
        }

        std::optional<std::string> path_for(server_db::Database &db,
                                            const std::string &id)
        {
            auto path = db.blob_path_for(id);
            if (!path)
                return std::nullopt;
            return path->string();
        }

        bool has_json_content_type(const httplib::Request &req)
        {
            const auto content_type = req.get_header_value("Content-Type");
            return content_type.rfind("application/json", 0) == 0;
        }

        // C2: thoi han toi da cua mot link chia se.
        constexpr std::int64_t kMaxShareSeconds = 30LL * 24 * 60 * 60;

        struct SharedNote
        {
            std::string note_id;
            std::string enc_name;
            std::int64_t size_bytes = 0;
            bool require_auth = false;
        };

        enum class ConsumeShareStatus
        {
            kOk,
            kNotFound,
            kGone,
            kDbError
        };

        struct ConsumeShareResult
        {
            ConsumeShareStatus status = ConsumeShareStatus::kDbError;
            SharedNote note;
        };

        // Doc metadata va tang luot xem trong cung db.with_db lock.
        ConsumeShareResult prepare_share(sqlite3 *db, std::string_view share_id,
                                         std::int64_t now)
        {
            Statement select(
                db,
                "SELECT s.note_id, s.expires_at, s.max_views, s.used_views, "
                "s.require_auth, s.revoked, n.enc_name, n.size_bytes "
                "FROM shares s JOIN notes n ON n.id = s.note_id WHERE s.id = ?1;");
            if (!select || !bind_text(select.get(), 1, share_id))
                return {ConsumeShareStatus::kDbError, {}};

            const int rc = sqlite3_step(select.get());
            if (rc == SQLITE_DONE)
                return {ConsumeShareStatus::kNotFound, {}};
            if (rc != SQLITE_ROW)
                return {ConsumeShareStatus::kDbError, {}};

            const std::int64_t expires_at = sqlite3_column_int64(select.get(), 1);
            const std::int64_t max_views = sqlite3_column_int64(select.get(), 2);
            const std::int64_t used_views = sqlite3_column_int64(select.get(), 3);
            const int require_auth = sqlite3_column_int(select.get(), 4);
            const int revoked = sqlite3_column_int(select.get(), 5);

            if (revoked != 0)
                return {ConsumeShareStatus::kNotFound, {}};
            if (expires_at <= now || (max_views > 0 && used_views >= max_views))
                return {ConsumeShareStatus::kGone, {}};

            const auto *note_value = sqlite3_column_text(select.get(), 0);
            const auto *name_value = sqlite3_column_text(select.get(), 6);
            SharedNote note{
                note_value ? std::string(reinterpret_cast<const char *>(note_value)) : std::string{},
                name_value ? std::string(reinterpret_cast<const char *>(name_value)) : std::string{},
                sqlite3_column_int64(select.get(), 7)};
            note.require_auth = require_auth != 0;
            return {ConsumeShareStatus::kOk, std::move(note)};
        }

        // Chỉ sau khi blob đã đọc thành công mới tăng lượt xem bằng UPDATE có điều kiện.
        ConsumeShareResult consume_share(sqlite3 *db, std::string_view share_id,
                                         std::int64_t now)
        {
            Statement update(
                db,
                "UPDATE shares SET used_views = used_views + 1 "
                "WHERE id = ?1 AND revoked = 0 "
                "AND expires_at > ?2 AND (max_views = 0 OR used_views < max_views);");
            if (!update || !bind_text(update.get(), 1, share_id) ||
                sqlite3_bind_int64(update.get(), 2, now) != SQLITE_OK)
                return {ConsumeShareStatus::kDbError, {}};

            const int rc = sqlite3_step(update.get());
            if (rc != SQLITE_DONE)
                return {ConsumeShareStatus::kDbError, {}};
            if (sqlite3_changes(db) == 1)
                return {ConsumeShareStatus::kOk, {}};

            // UPDATE không đổi dòng: phân loại lại share để trả 404/410/500 đúng.
            Statement select(
                db,
                "SELECT expires_at, max_views, used_views, revoked "
                "FROM shares WHERE id = ?1;");
            if (!select || !bind_text(select.get(), 1, share_id))
                return {ConsumeShareStatus::kDbError, {}};

            const int select_rc = sqlite3_step(select.get());
            if (select_rc == SQLITE_DONE)
                return {ConsumeShareStatus::kNotFound, {}};
            if (select_rc != SQLITE_ROW)
                return {ConsumeShareStatus::kDbError, {}};

            const std::int64_t expires_at = sqlite3_column_int64(select.get(), 0);
            const std::int64_t max_views = sqlite3_column_int64(select.get(), 1);
            const std::int64_t used_views = sqlite3_column_int64(select.get(), 2);
            const int revoked = sqlite3_column_int(select.get(), 3);

            if (revoked != 0)
                return {ConsumeShareStatus::kNotFound, {}};
            if (expires_at <= now || (max_views > 0 && used_views >= max_views))
                return {ConsumeShareStatus::kGone, {}};
            return {ConsumeShareStatus::kDbError, {}};
        }

    } // namespace

    void register_note_routes(httplib::Server &server, server_db::Database &db,
                              Authenticator authenticator,
                              std::size_t max_blob_bytes)
    {
        server.Post("/api/notes", [&db, authenticator](const httplib::Request &req,
                                                       httplib::Response &res)
                    {
    const auto owner_id = authenticate(req, res, authenticator);
    if (!owner_id) return;
    if (!has_json_content_type(req)) {
      send_error(res, 415, "unsupported_media_type",
                 "Metadata phai co Content-Type application/json.");
      return;
    }

    const json body = json::parse(req.body, nullptr, false);
    if (body.is_discarded() || !body.is_object() ||
        !body.contains("id") || !body["id"].is_string() ||
        !body.contains("enc_name") || !body["enc_name"].is_string() ||
        !body.contains("wrapped_nk") || !body["wrapped_nk"].is_string()) {
      send_error(res, 400, "invalid_request",
                 "Can cung cap id, enc_name va wrapped_nk dang chuoi.");
      return;
    }

    const std::string id = body["id"].get<std::string>();
    const std::string enc_name = body["enc_name"].get<std::string>();
    const std::string wrapped_nk = body["wrapped_nk"].get<std::string>();
    if (!server_util::is_valid_canonical_id(id)) {
      send_error(res, 400, "invalid_id", "note_id khong dung dinh dang.");
      return;
    }
    if (enc_name.empty() || enc_name.size() > 4096 ||
      enc_name.find('\0') != std::string::npos ||
        !server_util::is_valid_wrapped_key(wrapped_nk)) {
      send_error(res, 400, "invalid_metadata",
                 "enc_name rong/qua dai hoac wrapped_nk khong hop le.");
      return;
    }
    const auto blob_path = path_for(db, id);
    if (!blob_path) {
      send_error(res, 400, "invalid_id", "note_id khong dung dinh dang.");
      return;
    }

    const auto result = db.with_db([&](sqlite3* conn) {
      Statement stmt(conn,
                     "INSERT INTO notes(id, owner_id, enc_name, wrapped_nk, "
                     "size_bytes, blob_path, created_at) "
                     "VALUES(?1, ?2, ?3, ?4, -1, ?5, ?6);");
      if (!stmt || !bind_text(stmt.get(), 1, id) ||
          !bind_text(stmt.get(), 2, *owner_id) ||
          !bind_text(stmt.get(), 3, enc_name) ||
          !bind_text(stmt.get(), 4, wrapped_nk) ||
          !bind_text(stmt.get(), 5, *blob_path) ||
          sqlite3_bind_int64(stmt.get(), 6, unix_time_seconds()) != SQLITE_OK) {
        return SQLITE_ERROR;
      }
      return sqlite3_step(stmt.get());
    });

    if (result == SQLITE_CONSTRAINT || result == SQLITE_CONSTRAINT_PRIMARYKEY ||
        result == SQLITE_CONSTRAINT_UNIQUE) {
      send_error(res, 409, "duplicate_id", "note_id da ton tai.");
    } else if (result != SQLITE_DONE) {
      send_error(res, 500, "database_error",
                 "Khong tao duoc metadata ghi chu.");
    } else {
      res.set_header("Location", "/api/notes/" + id);
      send_json(res, 201, json{{"id", id}, {"status", "pending_blob"}});
    } });

        server.Put(R"(/api/notes/([^/]+)/blob)",
                   [&db, authenticator, max_blob_bytes](const httplib::Request &req,
                                                        httplib::Response &res)
                   {
                       const auto owner_id = authenticate(req, res, authenticator);
                       if (!owner_id)
                           return;
                       const std::string id = req.matches[1].str();
                       if (!server_util::is_valid_canonical_id(id))
                       {
                           send_error(res, 400, "invalid_id", "note_id khong dung dinh dang.");
                           return;
                       }
                       if (req.body.empty())
                       {
                           send_error(res, 400, "empty_blob", "Blob khong duoc rong.");
                           return;
                       }
                       if (req.body.size() > max_blob_bytes)
                       {
                           send_error(res, 413, "payload_too_large", "Blob vuot gioi han.");
                           return;
                       }
                       const auto content_type = req.get_header_value("Content-Type");
                       if (content_type != "application/octet-stream")
                       {
                           send_error(res, 415, "unsupported_media_type",
                                      "Blob phai co Content-Type application/octet-stream.");
                           return;
                       }
                       const auto final_path = db.blob_path_for(id);
                       if (!final_path)
                       {
                           send_error(res, 400, "invalid_id", "note_id khong dung dinh dang.");
                           return;
                       }

                       enum class UploadResult
                       {
                           kOk,
                           kNotFound,
                           kAlreadyUploaded,
                           kIoError,
                           kDbError
                       };
                       const auto result = db.with_db([&](sqlite3 *conn)
                                                      {
      auto note = find_note(conn, id, *owner_id, false);
      if (!note) return UploadResult::kNotFound;
      if (note->size_bytes >= 0) return UploadResult::kAlreadyUploaded;

      auto temp_path = *final_path;
      temp_path += ".upload.tmp";
      std::error_code ec;
      std::filesystem::remove(temp_path, ec);
      ec.clear();
      {
        std::ofstream out(temp_path, std::ios::binary | std::ios::trunc);
        if (!out) return UploadResult::kIoError;
        out.write(req.body.data(), static_cast<std::streamsize>(req.body.size()));
        out.flush();
        if (!out) {
          out.close();
          std::filesystem::remove(temp_path, ec);
          return UploadResult::kIoError;
        }
      }

      // A stale final file can remain if the process stopped after a previous
      // rename but before updating the staged database row.
      ec.clear();
      std::filesystem::remove(*final_path, ec);
      if (ec) {
        std::filesystem::remove(temp_path, ec);
        return UploadResult::kIoError;
      }
      ec.clear();
      std::filesystem::rename(temp_path, *final_path, ec);
      if (ec) {
        std::filesystem::remove(temp_path, ec);
        return UploadResult::kIoError;
      }

      Statement update(conn,
                       "UPDATE notes SET size_bytes = ?1 WHERE id = ?2 "
                       "AND owner_id = ?3 AND size_bytes = -1;");
      if (!update ||
          sqlite3_bind_int64(update.get(), 1,
                             static_cast<sqlite3_int64>(req.body.size())) !=
              SQLITE_OK ||
          !bind_text(update.get(), 2, id) ||
          !bind_text(update.get(), 3, *owner_id) ||
          sqlite3_step(update.get()) != SQLITE_DONE ||
          sqlite3_changes(conn) != 1) {
        std::filesystem::remove(*final_path, ec);
        return UploadResult::kDbError;
      }
      return UploadResult::kOk; });

                       switch (result)
                       {
                       case UploadResult::kOk:
                           res.status = 204;
                           break;
                       case UploadResult::kNotFound:
                           send_error(res, 404, "not_found", "Khong tim thay ghi chu.");
                           break;
                       case UploadResult::kAlreadyUploaded:
                           send_error(res, 409, "blob_exists", "Blob da duoc tai len.");
                           break;
                       case UploadResult::kIoError:
                           send_error(res, 500, "blob_storage_error", "Khong ghi duoc blob.");
                           break;
                       case UploadResult::kDbError:
                           send_error(res, 500, "database_error", "Khong cap nhat duoc metadata.");
                           break;
                       }
                   });

        server.Get("/api/notes", [&db, authenticator](const httplib::Request &req,
                                                      httplib::Response &res)
                   {
    const auto owner_id = authenticate(req, res, authenticator);
    if (!owner_id) return;
    const auto notes = db.with_db([&](sqlite3* conn)
                                      -> std::optional<std::vector<Note>> {
      std::vector<Note> result;
      Statement stmt(conn,
                     "SELECT id, enc_name, wrapped_nk, blob_path, size_bytes, "
                     "created_at FROM notes WHERE owner_id = ?1 "
                     "AND size_bytes >= 0 ORDER BY created_at DESC, id ASC;");
      if (!stmt || !bind_text(stmt.get(), 1, *owner_id)) return std::nullopt;
      int rc = SQLITE_OK;
      while ((rc = sqlite3_step(stmt.get())) == SQLITE_ROW) {
        const auto text_at = [&stmt](int column) {
          const auto* value = sqlite3_column_text(stmt.get(), column);
          return value ? std::string(reinterpret_cast<const char*>(value))
                       : std::string{};
        };
        result.push_back(Note{text_at(0), text_at(1), text_at(2), text_at(3),
                              sqlite3_column_int64(stmt.get(), 4),
                              sqlite3_column_int64(stmt.get(), 5)});
      }
      if (rc != SQLITE_DONE) return std::nullopt;
      return result;
    });
    if (!notes) {
      send_error(res, 500, "database_error", "Khong liet ke duoc ghi chu.");
      return;
    }
    json items = json::array();
    for (const auto& note : *notes) items.push_back(note_json(note));
    send_json(res, 200, json{{"notes", std::move(items)}}); });

        server.Get(R"(/api/notes/([^/]+)/blob)",
                   [&db, authenticator, max_blob_bytes](const httplib::Request &req,
                                                        httplib::Response &res)
                   {
                       const auto owner_id = authenticate(req, res, authenticator);
                       if (!owner_id)
                           return;
                       const std::string id = req.matches[1].str();
                       if (!server_util::is_valid_canonical_id(id))
                       {
                           send_error(res, 400, "invalid_id", "note_id khong dung dinh dang.");
                           return;
                       }
                       auto note = db.with_db([&](sqlite3 *conn)
                                              { return find_note(conn, id, *owner_id, true); });
                       if (!note)
                       {
                           send_error(res, 404, "not_found", "Khong tim thay ghi chu.");
                           return;
                       }
                       const auto path = db.blob_path_for(id);
                       if (!path)
                       {
                           send_error(res, 400, "invalid_id", "note_id khong dung dinh dang.");
                           return;
                       }
                       std::error_code ec;
                       const auto file_size = std::filesystem::file_size(*path, ec);
                       if (ec || file_size > max_blob_bytes ||
                           file_size != static_cast<std::uintmax_t>(note->size_bytes))
                       {
                           send_error(res, 404, "blob_not_found", "Khong tim thay blob day du.");
                           return;
                       }
                       std::ifstream in(*path, std::ios::binary);
                       if (!in)
                       {
                           send_error(res, 404, "blob_not_found", "Khong tim thay blob.");
                           return;
                       }
                       std::string bytes((std::istreambuf_iterator<char>(in)),
                                         std::istreambuf_iterator<char>());
                       if (in.bad() || bytes.size() != file_size)
                       {
                           send_error(res, 500, "blob_read_error", "Khong doc duoc blob day du.");
                           return;
                       }
                       res.set_content(std::move(bytes), "application/octet-stream");
                   });

        server.Get(R"(/api/notes/([^/]+))",
                   [&db, authenticator](const httplib::Request &req,
                                        httplib::Response &res)
                   {
                       const auto owner_id = authenticate(req, res, authenticator);
                       if (!owner_id)
                           return;
                       const std::string id = req.matches[1].str();
                       if (!server_util::is_valid_canonical_id(id))
                       {
                           send_error(res, 400, "invalid_id", "note_id khong dung dinh dang.");
                           return;
                       }
                       auto note = db.with_db([&](sqlite3 *conn)
                                              { return find_note(conn, id, *owner_id, true); });
                       if (!note)
                       {
                           send_error(res, 404, "not_found", "Khong tim thay ghi chu.");
                           return;
                       }
                       send_json(res, 200, note_json(*note));
                   });

        server.Delete(R"(/api/notes/([^/]+))",
                      [&db, authenticator](const httplib::Request &req,
                                           httplib::Response &res)
                      {
                          const auto owner_id = authenticate(req, res, authenticator);
                          if (!owner_id)
                              return;
                          const std::string id = req.matches[1].str();
                          if (!server_util::is_valid_canonical_id(id))
                          {
                              send_error(res, 400, "invalid_id", "note_id khong dung dinh dang.");
                              return;
                          }
                          const auto path = db.blob_path_for(id);
                          if (!path)
                          {
                              send_error(res, 400, "invalid_id", "note_id khong dung dinh dang.");
                              return;
                          }

                          enum class DeleteResult
                          {
                              kOk,
                              kNotFound,
                              kDbError,
                              kFileError
                          };
                          const auto result = db.with_db([&](sqlite3 *conn)
                                                         {
      Statement stmt(conn, "DELETE FROM notes WHERE id = ?1 AND owner_id = ?2;");
      if (!stmt || !bind_text(stmt.get(), 1, id) ||
          !bind_text(stmt.get(), 2, *owner_id) ||
          sqlite3_step(stmt.get()) != SQLITE_DONE) {
        return DeleteResult::kDbError;
      }
      if (sqlite3_changes(conn) != 1) return DeleteResult::kNotFound;
      std::error_code ec;
      std::filesystem::remove(*path, ec);
      return ec ? DeleteResult::kFileError : DeleteResult::kOk; });
                          switch (result)
                          {
                          case DeleteResult::kOk:
                              res.status = 204;
                              break;
                          case DeleteResult::kNotFound:
                              send_error(res, 404, "not_found", "Khong tim thay ghi chu.");
                              break;
                          case DeleteResult::kDbError:
                              send_error(res, 500, "database_error", "Khong xoa duoc ghi chu.");
                              break;
                          case DeleteResult::kFileError:
                              send_error(res, 500, "blob_storage_error",
                                         "Da xoa metadata nhung khong xoa duoc blob.");
                              break;
                          }
                      });

        // ---- C2: URL chia se tam thoi ----
        // Server khong bao gio nhan NK: khoa nam sau dau # trong URL, chi o client.

        server.Post(R"(/api/notes/([^/]+)/shares)",
                    [&db, authenticator](const httplib::Request &req,
                                         httplib::Response &res)
                    {
                        const auto owner_id = authenticate(req, res, authenticator);
                        if (!owner_id)
                            return;
                        const std::string note_id = req.matches[1].str();
                        if (!server_util::is_valid_canonical_id(note_id))
                        {
                            send_error(res, 400, "invalid_id", "note_id khong dung dinh dang.");
                            return;
                        }
                        if (!has_json_content_type(req))
                        {
                            send_error(res, 415, "unsupported_media_type",
                                       "Yeu cau phai co Content-Type application/json.");
                            return;
                        }
                        const json body = json::parse(req.body, nullptr, false);
                        if (!body.is_object() || !body.contains("expires_in") ||
                            !body["expires_in"].is_number_unsigned() ||
                            (body.contains("max_views") &&
                             !body["max_views"].is_number_unsigned()) ||
                            (body.contains("require_auth") && !body["require_auth"].is_boolean()))
                        {
                            send_error(res, 400, "invalid_request",
                                       "Can expires_in (giay); max_views, require_auth la tuy chon.");
                            return;
                        }
                        const auto expires_in = body["expires_in"].get<std::uint64_t>();
                        const auto max_views = body.value("max_views", std::uint64_t{0});
                        const bool require_auth = body.value("require_auth", false);
                        if (expires_in == 0 ||
                            expires_in > static_cast<std::uint64_t>(kMaxShareSeconds) ||
                            max_views > 1000000)
                        {
                            send_error(res, 400, "invalid_request",
                                       "expires_in (1 giay den 30 ngay) hoac max_views khong hop le.");
                            return;
                        }

                        const std::string share_id = crypto::new_object_id();
                        const std::int64_t now = unix_time_seconds();
                        const std::int64_t expires_at =
                            now + static_cast<std::int64_t>(expires_in);

                        const int status = db.with_db([&](sqlite3 *conn)
                                                      {
      if (!find_note(conn, note_id, *owner_id, true)) return 404;
      Statement stmt(conn,
                     "INSERT INTO shares(id, note_id, expires_at, max_views, created_at, require_auth) "
                     "VALUES(?1, ?2, ?3, ?4, ?5, ?6);");
      if (!stmt || !bind_text(stmt.get(), 1, share_id) ||
          !bind_text(stmt.get(), 2, note_id) ||
          sqlite3_bind_int64(stmt.get(), 3, expires_at) != SQLITE_OK ||
          sqlite3_bind_int64(stmt.get(), 4, static_cast<sqlite3_int64>(max_views)) != SQLITE_OK ||
          sqlite3_bind_int64(stmt.get(), 5, now) != SQLITE_OK ||
          sqlite3_bind_int(stmt.get(), 6, require_auth ? 1 : 0) != SQLITE_OK ||
          sqlite3_step(stmt.get()) != SQLITE_DONE) {
        return 500;
      }
      return 201; });

                        if (status == 404)
                            send_error(res, 404, "not_found", "Khong tim thay ghi chu.");
                        else if (status != 201)
                            send_error(res, 500, "database_error", "Khong tao duoc link chia se.");
                        else
                            send_json(res, 201, json{{"share_id", share_id}, {"expires_at", expires_at}});
                    });

        server.Get(R"(/s/([^/]+))",
                   [&db, authenticator, max_blob_bytes](const httplib::Request &req,
                                                        httplib::Response &res)
                   {
                       const auto not_found = [&res]
                       {
                           send_error(res, 404, "share_unavailable",
                                      "Link khong ton tai hoac da het hieu luc.");
                       };
                       const std::string share_id = req.matches[1].str();
                       // HEAD cung di vao handler GET: khong de no tieu ton luot xem.
                       if (req.method != "GET" ||
                           !server_util::is_valid_canonical_id(share_id))
                       {
                           not_found();
                           return;
                       }
                       const auto now = unix_time_seconds();
                       const auto prepared = db.with_db([&](sqlite3 *conn)
                                                        { return prepare_share(conn, share_id, now); });
                       if (prepared.status == ConsumeShareStatus::kNotFound)
                       {
                           not_found();
                           return;
                       }
                       if (prepared.status == ConsumeShareStatus::kGone)
                       {
                           send_error(res, 410, "share_gone",
                                      "Link da het han hoac da het so luot truy cap.");
                           return;
                       }
                       if (prepared.status != ConsumeShareStatus::kOk)
                       {
                           send_error(res, 500, "database_error", "Khong truy xuat duoc link chia se.");
                           return;
                       }

                       const auto &note = prepared.note;
                       // C3a: kiem tra JWT TRUOC khi doc blob va tru luot.
                       if (note.require_auth && !authenticate(req, res, authenticator))
                       {
                           send_error(res, 401, "unauthorized", "Link nay yeu cau dang nhap.");
                           return;
                       }
                       const auto path = db.blob_path_for(note.note_id);
                       std::error_code ec;
                       const auto file_size =
                           path ? std::filesystem::file_size(*path, ec) : 0;
                       if (!path || ec || file_size > max_blob_bytes ||
                           file_size != static_cast<std::uintmax_t>(note.size_bytes))
                       {
                           not_found();
                           return;
                       }
                       std::ifstream in(*path, std::ios::binary);
                       if (!in)
                       {
                           not_found();
                           return;
                       }
                       std::string bytes((std::istreambuf_iterator<char>(in)),
                                         std::istreambuf_iterator<char>());
                       if (in.bad() || bytes.size() != file_size)
                       {
                           send_error(res, 500, "blob_read_error", "Khong doc duoc blob day du.");
                           return;
                       }

                       const auto consumed = db.with_db([&](sqlite3 *conn)
                                                        { return consume_share(conn, share_id, now); });
                       if (consumed.status == ConsumeShareStatus::kNotFound)
                       {
                           not_found();
                           return;
                       }
                       if (consumed.status == ConsumeShareStatus::kGone)
                       {
                           send_error(res, 410, "share_gone",
                                      "Link da het han hoac da het so luot truy cap.");
                           return;
                       }
                       if (consumed.status != ConsumeShareStatus::kOk)
                       {
                           send_error(res, 500, "database_error", "Khong cap nhat duoc luot xem.");
                           return;
                       }

                       res.set_header("X-Note-Id", note.note_id);
                       res.set_header("X-Enc-Name", note.enc_name);
                       res.set_header("Cache-Control", "no-store");
                       res.set_content(std::move(bytes), "application/octet-stream");
                   });

        // C3a: chu ghi chu huy link. Nguoi khac nhan 404 nhu link khong ton tai.
        server.Delete(R"(/api/shares/([^/]+))",
                      [&db, authenticator](const httplib::Request &req,
                                           httplib::Response &res)
                      {
                          const auto owner_id = authenticate(req, res, authenticator);
                          if (!owner_id)
                              return;
                          const std::string share_id = req.matches[1].str();
                          if (!server_util::is_valid_canonical_id(share_id))
                          {
                              send_error(res, 400, "invalid_id", "share_id khong dung dinh dang.");
                              return;
                          }
                          const int status = db.with_db([&](sqlite3 *conn)
                                                        {
      Statement stmt(conn,
                     "UPDATE shares SET revoked = 1 WHERE id = ?1 "
                     "AND note_id IN (SELECT id FROM notes WHERE owner_id = ?2);");
      if (!stmt || !bind_text(stmt.get(), 1, share_id) ||
          !bind_text(stmt.get(), 2, *owner_id) ||
          sqlite3_step(stmt.get()) != SQLITE_DONE) {
        return 500;
      }
      return sqlite3_changes(conn) == 1 ? 204 : 404; });

                          if (status == 204)
                              res.status = 204;
                          else if (status == 404)
                              send_error(res, 404, "not_found", "Khong tim thay link chia se.");
                          else
                              send_error(res, 500, "database_error", "Khong huy duoc link chia se.");
                      });
    }

} // namespace server_api