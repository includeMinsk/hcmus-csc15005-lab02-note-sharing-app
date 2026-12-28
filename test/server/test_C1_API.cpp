#include <gtest/gtest.h>
#include <httplib.h>
#include <sqlite3.h>

#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>

#include "crypto/crypto.h"
#include "db.h"
#include "notes_api.h"

namespace
{

    using json = nlohmann::json;

    constexpr char kAlice[] = "AAAAAAAAAAAAAAAAAAAAAA";
    constexpr char kBob[] = "AQAAAAAAAAAAAAAAAAAAAA";

    bool insert_user(server_db::Database &db, const std::string &id,
                     const std::string &username)
    {
        return db.with_db([&](sqlite3 *conn)
                          {
    sqlite3_stmt* stmt = nullptr;
    const char* sql =
        "INSERT INTO users(id, username, salt, kdf_m_kib, kdf_t, kdf_p, "
        "auth_hash, server_salt, server_kdf_m_kib, server_kdf_t, "
        "server_kdf_p, public_key, wrapped_uk, wrapped_private_key, created_at) "
        "VALUES(?1, ?2, 's', 65536, 3, 1, 'h', 'ss', 19456, 2, 1, 'pk', "
        "'uk', 'pr', 1);";
    if (sqlite3_prepare_v2(conn, sql, -1, &stmt, nullptr) != SQLITE_OK) {
      return false;
    }
    sqlite3_bind_text(stmt, 1, id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, username.c_str(), -1, SQLITE_TRANSIENT);
    const bool inserted = sqlite3_step(stmt) == SQLITE_DONE;
    sqlite3_finalize(stmt);
    return inserted; });
    }

    class NoteApiTest : public ::testing::Test
    {
    protected:
        void SetUp() override
        {
            temp_dir_ = std::filesystem::temp_directory_path() /
                        ("noteshare_c1_" + crypto::base64url_encode(crypto::random_bytes(8)));
            db_ = std::make_unique<server_db::Database>();
            std::string error;
            ASSERT_TRUE(db_->open((temp_dir_ / "test.db").string(),
                                  (temp_dir_ / "blobs").string(), error))
                << error;
            ASSERT_TRUE(insert_user(*db_, kAlice, "alice"));
            ASSERT_TRUE(insert_user(*db_, kBob, "bob"));

            server_api::register_note_routes(
                server_, *db_, [](const httplib::Request &req) -> std::optional<std::string>
                {
          const auto id = req.get_header_value("X-Test-User");
          if (id == kAlice || id == kBob) return id;
          return std::nullopt; },
                1024 * 1024);
            server_.set_payload_max_length(2 * 1024 * 1024);
            port_ = server_.bind_to_any_port("127.0.0.1");
            ASSERT_GT(port_, 0);
            server_thread_ = std::thread([this]
                                         { server_.listen_after_bind(); });
            client_ = std::make_unique<httplib::Client>("127.0.0.1", port_);

            const httplib::Headers alice{{"X-Test-User", kAlice}};
            bool ready = false;
            for (int attempt = 0; attempt < 100 && !ready; ++attempt)
            {
                ready = client_->Get("/api/notes", alice) != nullptr;
                if (!ready)
                    std::this_thread::yield();
            }
            ASSERT_TRUE(ready) << "test HTTP server did not start";
        }

        void TearDown() override
        {
            server_.stop();
            if (server_thread_.joinable())
                server_thread_.join();
            client_.reset();
            db_.reset();
            std::error_code ec;
            std::filesystem::remove_all(temp_dir_, ec);
        }

        std::string new_note_id() const
        {
            return crypto::base64url_encode(crypto::random_bytes(16));
        }

        std::string wrapped_key() const
        {
            return crypto::base64url_encode(crypto::Bytes(60, 0));
        }

        httplib::Headers alice_headers() const
        {
            return {{"X-Test-User", kAlice}};
        }
        httplib::Headers bob_headers() const
        {
            return {{"X-Test-User", kBob}};
        }

        httplib::Server server_;
        std::unique_ptr<server_db::Database> db_;
        std::unique_ptr<httplib::Client> client_;
        std::thread server_thread_;
        std::filesystem::path temp_dir_;
        int port_ = 0;
    };

    TEST_F(NoteApiTest, MetadataBlobAndOwnerScopedCrud)
    {
        const std::string id = new_note_id();
        const json metadata{{"id", id}, {"enc_name", "encrypted-name"}, {"wrapped_nk", wrapped_key()}};

        auto created = client_->Post("/api/notes", alice_headers(), metadata.dump(),
                                     "application/json");
        ASSERT_NE(created, nullptr);
        ASSERT_EQ(created->status, 201) << created->body;
        EXPECT_EQ(json::parse(created->body)["status"], "pending_blob");

        auto incomplete = client_->Get("/api/notes", alice_headers());
        ASSERT_NE(incomplete, nullptr);
        EXPECT_EQ(json::parse(incomplete->body)["notes"].size(), 0);

        const std::string blob("cipher\0text\xff", 12);
        auto uploaded = client_->Put("/api/notes/" + id + "/blob", alice_headers(),
                                     blob, "application/octet-stream");
        ASSERT_NE(uploaded, nullptr);
        ASSERT_EQ(uploaded->status, 204) << uploaded->body;

        auto detail = client_->Get("/api/notes/" + id, alice_headers());
        ASSERT_NE(detail, nullptr);
        ASSERT_EQ(detail->status, 200) << detail->body;
        const auto detail_json = json::parse(detail->body);
        EXPECT_EQ(detail_json["id"], id);
        EXPECT_EQ(detail_json["enc_name"], "encrypted-name");
        EXPECT_EQ(detail_json["size_bytes"], blob.size());

        auto downloaded = client_->Get("/api/notes/" + id + "/blob", alice_headers());
        ASSERT_NE(downloaded, nullptr);
        EXPECT_EQ(downloaded->status, 200);
        EXPECT_EQ(downloaded->get_header_value("Content-Type"),
                  "application/octet-stream");
        EXPECT_EQ(downloaded->body, blob);

        auto bob_detail = client_->Get("/api/notes/" + id, bob_headers());
        ASSERT_NE(bob_detail, nullptr);
        EXPECT_EQ(bob_detail->status, 404);
        auto bob_delete = client_->Delete("/api/notes/" + id, bob_headers());
        ASSERT_NE(bob_delete, nullptr);
        EXPECT_EQ(bob_delete->status, 404);

        auto listed = client_->Get("/api/notes", alice_headers());
        ASSERT_NE(listed, nullptr);
        ASSERT_EQ(listed->status, 200);
        EXPECT_EQ(json::parse(listed->body)["notes"].size(), 1);

        const auto blob_path = db_->blob_path_for(id);
        ASSERT_TRUE(blob_path.has_value());
        ASSERT_TRUE(std::filesystem::exists(*blob_path));
        auto removed = client_->Delete("/api/notes/" + id, alice_headers());
        ASSERT_NE(removed, nullptr);
        EXPECT_EQ(removed->status, 204);
        EXPECT_FALSE(std::filesystem::exists(*blob_path));
        auto missing = client_->Get("/api/notes/" + id, alice_headers());
        ASSERT_NE(missing, nullptr);
        EXPECT_EQ(missing->status, 404);
    }

    TEST_F(NoteApiTest, RejectsInvalidDuplicateAndUnauthenticatedRequests)
    {
        const json invalid{{"id", "../bad"}, {"enc_name", "x"}, {"wrapped_nk", wrapped_key()}};
        auto invalid_response = client_->Post("/api/notes", alice_headers(),
                                              invalid.dump(), "application/json");
        ASSERT_NE(invalid_response, nullptr);
        EXPECT_EQ(invalid_response->status, 400);

        const std::string id = new_note_id();
        const json metadata{{"id", id}, {"enc_name", "encrypted-name"}, {"wrapped_nk", wrapped_key()}};
        auto created = client_->Post("/api/notes", alice_headers(), metadata.dump(),
                                     "application/json");
        ASSERT_NE(created, nullptr);
        ASSERT_EQ(created->status, 201);
        auto duplicate = client_->Post("/api/notes", alice_headers(), metadata.dump(),
                                       "application/json");
        ASSERT_NE(duplicate, nullptr);
        EXPECT_EQ(duplicate->status, 409);

        auto unauthenticated = client_->Get("/api/notes");
        ASSERT_NE(unauthenticated, nullptr);
        EXPECT_EQ(unauthenticated->status, 401);
    }

    TEST_F(NoteApiTest, EnforcesBlobLimitAndSingleUpload)
    {
        const std::string id = new_note_id();
        const json metadata{{"id", id}, {"enc_name", "encrypted-name"}, {"wrapped_nk", wrapped_key()}};
        auto created = client_->Post("/api/notes", alice_headers(), metadata.dump(),
                                     "application/json");
        ASSERT_NE(created, nullptr);
        ASSERT_EQ(created->status, 201);

        auto too_large = client_->Put("/api/notes/" + id + "/blob", alice_headers(),
                                      std::string(1024 * 1024 + 1, 'x'),
                                      "application/octet-stream");
        ASSERT_NE(too_large, nullptr);
        EXPECT_EQ(too_large->status, 413);

        auto uploaded = client_->Put("/api/notes/" + id + "/blob", alice_headers(),
                                     "blob", "application/octet-stream");
        ASSERT_NE(uploaded, nullptr);
        ASSERT_EQ(uploaded->status, 204);
        auto second_upload = client_->Put("/api/notes/" + id + "/blob", alice_headers(),
                                          "other", "application/octet-stream");
        ASSERT_NE(second_upload, nullptr);
        EXPECT_EQ(second_upload->status, 409);
    }

    TEST_F(NoteApiTest, C2ShareLifecycleAndViewLimit)
    {
        const std::string id = new_note_id();
        const json metadata{{"id", id}, {"enc_name", "encrypted-name"}, {"wrapped_nk", wrapped_key()}};
        ASSERT_EQ(client_->Post("/api/notes", alice_headers(), metadata.dump(), "application/json")->status, 201);
        ASSERT_EQ(client_->Put("/api/notes/" + id + "/blob", alice_headers(), "ciphertext",
                               "application/octet-stream")
                      ->status,
                  204);

        const json share_body{{"expires_in", 3600}, {"max_views", 1}};
        auto created = client_->Post("/api/notes/" + id + "/shares", alice_headers(),
                                     share_body.dump(), "application/json");
        ASSERT_NE(created, nullptr);
        ASSERT_EQ(created->status, 201) << created->body;
        const std::string share_id = json::parse(created->body)["share_id"];

        auto first = client_->Get("/s/" + share_id);
        ASSERT_NE(first, nullptr);
        EXPECT_EQ(first->status, 200);
        EXPECT_EQ(first->body, "ciphertext");

        auto second = client_->Get("/s/" + share_id);
        ASSERT_NE(second, nullptr);
        EXPECT_EQ(second->status, 410);

        const json unlimited{{"expires_in", 3600}, {"max_views", 0}};
        auto unlimited_created = client_->Post("/api/notes/" + id + "/shares", alice_headers(),
                                               unlimited.dump(), "application/json");
        ASSERT_EQ(unlimited_created->status, 201);
        const std::string unlimited_id = json::parse(unlimited_created->body)["share_id"];

        db_->with_db([&](sqlite3 *conn)
                     {
                         sqlite3_stmt *stmt = nullptr;
                         sqlite3_prepare_v2(conn,
                                            "UPDATE shares SET expires_at = 1 WHERE id = ?1;",
                                            -1, &stmt, nullptr);
                         sqlite3_bind_text(stmt, 1, unlimited_id.c_str(), -1, SQLITE_TRANSIENT);
                         sqlite3_step(stmt);
                         sqlite3_finalize(stmt); });
        EXPECT_EQ(client_->Get("/s/" + unlimited_id)->status, 410);

        db_->with_db([&](sqlite3 *conn)
                     {
                         sqlite3_stmt *stmt = nullptr;
                         sqlite3_prepare_v2(conn,
                                            "UPDATE shares SET revoked = 1, expires_at = expires_at + 3600 "
                                            "WHERE id = ?1;",
                                            -1, &stmt, nullptr);
                         sqlite3_bind_text(stmt, 1, unlimited_id.c_str(), -1, SQLITE_TRANSIENT);
                         sqlite3_step(stmt);
                         sqlite3_finalize(stmt); });
        EXPECT_EQ(client_->Get("/s/" + unlimited_id)->status, 404);

        auto bob_share = client_->Post("/api/notes/" + id + "/shares", bob_headers(),
                                       share_body.dump(), "application/json");
        ASSERT_NE(bob_share, nullptr);
        EXPECT_EQ(bob_share->status, 404);
    }

    TEST_F(NoteApiTest, C2ShareBlobMissingDoesNotDecrementViews)
    {
        const std::string id = new_note_id();
        const json metadata{{"id", id}, {"enc_name", "encrypted-name"}, {"wrapped_nk", wrapped_key()}};
        ASSERT_EQ(client_->Post("/api/notes", alice_headers(), metadata.dump(), "application/json")->status, 201);
        ASSERT_EQ(client_->Put("/api/notes/" + id + "/blob", alice_headers(), "ciphertext",
                               "application/octet-stream")
                      ->status,
                  204);

        const json share_body{{"expires_in", 3600}, {"max_views", 1}};
        auto created = client_->Post("/api/notes/" + id + "/shares", alice_headers(),
                                     share_body.dump(), "application/json");
        ASSERT_NE(created, nullptr);
        ASSERT_EQ(created->status, 201) << created->body;
        const std::string share_id = json::parse(created->body)["share_id"];

        const auto blob_path = db_->blob_path_for(id);
        ASSERT_TRUE(blob_path.has_value());
        std::error_code ec;
        std::filesystem::remove(*blob_path, ec);
        ASSERT_FALSE(ec);

        auto missing = client_->Get("/s/" + share_id);
        ASSERT_NE(missing, nullptr);
        EXPECT_EQ(missing->status, 404);

        int used_views = -1;
        db_->with_db([&](sqlite3 *conn)
                     {
                         sqlite3_stmt *stmt = nullptr;
                         sqlite3_prepare_v2(conn,
                                            "SELECT used_views FROM shares WHERE id = ?1;",
                                            -1, &stmt, nullptr);
                         sqlite3_bind_text(stmt, 1, share_id.c_str(), -1, SQLITE_TRANSIENT);
                         if (sqlite3_step(stmt) == SQLITE_ROW)
                             used_views = sqlite3_column_int(stmt, 0);
                         sqlite3_finalize(stmt); });
        EXPECT_EQ(used_views, 0);

        {
            std::ofstream restored(*blob_path, std::ios::binary | std::ios::trunc);
            restored.write("ciphertext", 10);
            ASSERT_TRUE(restored);
        }

        auto restored_response = client_->Get("/s/" + share_id);
        ASSERT_NE(restored_response, nullptr);
        EXPECT_EQ(restored_response->status, 200);
        EXPECT_EQ(restored_response->body, "ciphertext");

        auto exhausted = client_->Get("/s/" + share_id);
        ASSERT_NE(exhausted, nullptr);
        EXPECT_EQ(exhausted->status, 410);
    }
    
    TEST_F(NoteApiTest, CreateShareRejectsNonJsonContentType)
    {
        const std::string id = new_note_id();
        const json metadata{{"id", id}, {"enc_name", "encrypted-name"}, {"wrapped_nk", wrapped_key()}};
        ASSERT_EQ(client_->Post("/api/notes", alice_headers(), metadata.dump(), "application/json")->status, 201);
        ASSERT_EQ(client_->Put("/api/notes/" + id + "/blob", alice_headers(), "ciphertext",
                               "application/octet-stream")
                      ->status,
                  204);

        auto res = client_->Post("/api/notes/" + id + "/shares", alice_headers(),
                                 R"({"expires_in":3600,"max_views":1})",
                                 "text/plain");
        ASSERT_NE(res, nullptr);
        EXPECT_EQ(res->status, 415);
    }
} // namespace