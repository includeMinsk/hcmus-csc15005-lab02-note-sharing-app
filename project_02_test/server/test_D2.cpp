#include <gtest/gtest.h>
#include <httplib.h>
#include <sqlite3.h>

#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>

#include "auth.h"
#include "crypto/crypto.h"
#include "db.h"
#include "e2e_api.h"
#include "notes_api.h"

namespace {

using json = nlohmann::json;

struct TestUser {
  std::string username;
  std::string user_id;
  crypto::SecureBytes uk;
  crypto::SecureBytes private_key;
  crypto::Bytes public_key;
};

TestUser make_test_user(const std::string& username) {
  TestUser u;
  u.username = username;
  u.user_id = crypto::new_object_id();
  u.uk = crypto::random_secure(crypto::kKeySize);
  auto kp = crypto::x25519_generate();
  u.private_key = std::move(kp.private_key);
  u.public_key = std::move(kp.public_key);
  return u;
}

bool insert_user(server_db::Database& db, const TestUser& user) {
  const std::string pk_b64 = crypto::base64url_encode(user.public_key);
  return db.with_db([&](sqlite3* conn) {
    sqlite3_stmt* stmt = nullptr;
    const char* sql =
        "INSERT INTO users(id, username, salt, kdf_m_kib, kdf_t, kdf_p, "
        "auth_hash, server_salt, server_kdf_m_kib, server_kdf_t, "
        "server_kdf_p, public_key, wrapped_uk, wrapped_private_key, created_at) "
        "VALUES(?1, ?2, 's', 65536, 3, 1, 'h', 'ss', 19456, 2, 1, ?3, "
        "'uk', 'pr', 1);";
    if (sqlite3_prepare_v2(conn, sql, -1, &stmt, nullptr) != SQLITE_OK) {
      return false;
    }
    sqlite3_bind_text(stmt, 1, user.user_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, user.username.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, pk_b64.c_str(), -1, SQLITE_TRANSIENT);
    const bool inserted = sqlite3_step(stmt) == SQLITE_DONE;
    sqlite3_finalize(stmt);
    return inserted;
  });
}

class E2eApiTest : public ::testing::Test {
 protected:
  void SetUp() override {
    alice_ = make_test_user("alice");
    bob_ = make_test_user("bob");
    charlie_ = make_test_user("charlie");

    temp_dir_ = std::filesystem::temp_directory_path() /
                ("noteshare_d2_" + crypto::base64url_encode(crypto::random_bytes(8)));
    db_ = std::make_unique<server_db::Database>();
    std::string error;
    ASSERT_TRUE(db_->open((temp_dir_ / "test.db").string(),
                          (temp_dir_ / "blobs").string(), error))
        << error;
    ASSERT_TRUE(insert_user(*db_, alice_));
    ASSERT_TRUE(insert_user(*db_, bob_));
    ASSERT_TRUE(insert_user(*db_, charlie_));

    const server_api::Authenticator auth =
        [this](const httplib::Request& req) -> std::optional<std::string> {
      const auto id = req.get_header_value("X-Test-User");
      if (id == alice_.user_id || id == bob_.user_id || id == charlie_.user_id) {
        return id;
      }
      return std::nullopt;
    };

    server_api::register_note_routes(server_, *db_, auth, 1024 * 1024);
    server_api::register_e2e_routes(server_, *db_, auth, 1024 * 1024);
    server_.set_payload_max_length(2 * 1024 * 1024);

    port_ = server_.bind_to_any_port("127.0.0.1");
    ASSERT_GT(port_, 0);
    server_thread_ = std::thread([this] { server_.listen_after_bind(); });
    client_ = std::make_unique<httplib::Client>("127.0.0.1", port_);

    bool ready = false;
    for (int attempt = 0; attempt < 100 && !ready; ++attempt) {
      ready = client_->Get("/api/e2e/inbox", headers_for(alice_)) != nullptr;
      if (!ready) std::this_thread::yield();
    }
    ASSERT_TRUE(ready) << "test HTTP server did not start";
  }

  void TearDown() override {
    server_.stop();
    if (server_thread_.joinable()) server_thread_.join();
    client_.reset();
    db_.reset();
    std::error_code ec;
    std::filesystem::remove_all(temp_dir_, ec);
  }

  httplib::Headers headers_for(const TestUser& u) const {
    return {{"X-Test-User", u.user_id}};
  }

  // Tao va upload mot ghi chu da ma hoa day du thuoc ve `owner`.
  std::string create_uploaded_note(const TestUser& owner,
                                   const crypto::SecureBytes& nk,
                                   const std::string& enc_name,
                                   const crypto::Bytes& encrypted_blob) {
    const std::string note_id = crypto::new_object_id();
    const std::string wrapped_nk_owner =
        crypto::base64url_encode(crypto::wrap_note_key(owner.uk, nk, note_id));
    const json meta{{"id", note_id},
                    {"enc_name", enc_name},
                    {"wrapped_nk", wrapped_nk_owner}};

    auto created = client_->Post("/api/notes", headers_for(owner), meta.dump(),
                                 "application/json");
    EXPECT_NE(created, nullptr);
    if (!created || created->status != 201) return {};

    const std::string raw_blob(
        reinterpret_cast<const char*>(encrypted_blob.data()),
        encrypted_blob.size());
    auto uploaded =
        client_->Put("/api/notes/" + note_id + "/blob", headers_for(owner),
                     raw_blob, "application/octet-stream");
    EXPECT_NE(uploaded, nullptr);
    if (!uploaded || uploaded->status != 204) return {};
    return note_id;
  }

  TestUser alice_;
  TestUser bob_;
  TestUser charlie_;
  httplib::Server server_;
  std::unique_ptr<server_db::Database> db_;
  std::unique_ptr<httplib::Client> client_;
  std::thread server_thread_;
  std::filesystem::path temp_dir_;
  int port_ = 0;
};

TEST_F(E2eApiTest, PublicKeyLookupAndClientSideFingerprintVerification) {
  auto res = client_->Get("/api/users/bob/public-key", headers_for(alice_));
  ASSERT_NE(res, nullptr);
  ASSERT_EQ(res->status, 200) << res->body;

  const json body = json::parse(res->body);
  EXPECT_EQ(body["user_id"], bob_.user_id);
  EXPECT_EQ(body["username"], "bob");
  EXPECT_EQ(body["public_key"], crypto::base64url_encode(bob_.public_key));
  // Server khong duoc tu tinh san fingerprint (client phai tu tinh SHA-256 cuc bo)
  EXPECT_FALSE(body.contains("fingerprint"));

  const crypto::Bytes fetched_pk =
      crypto::base64url_decode(body["public_key"].get<std::string>());
  const std::string bob_out_of_band_fp = crypto::fingerprint(bob_.public_key);
  EXPECT_TRUE(crypto::verify_fingerprint(fetched_pk, bob_out_of_band_fp));
  EXPECT_FALSE(crypto::verify_fingerprint(
      fetched_pk, crypto::fingerprint(charlie_.public_key)));

  // Nguoi dung khong ton tai -> 404
  auto missing = client_->Get("/api/users/nobody/public-key", headers_for(alice_));
  ASSERT_NE(missing, nullptr);
  EXPECT_EQ(missing->status, 404);

  // Username sai dinh dang -> 400
  auto bad_short = client_->Get("/api/users/ab/public-key", headers_for(alice_));
  ASSERT_NE(bad_short, nullptr);
  EXPECT_EQ(bad_short->status, 400);

  auto bad_char = client_->Get("/api/users/bad$user/public-key", headers_for(alice_));
  ASSERT_NE(bad_char, nullptr);
  EXPECT_EQ(bad_char->status, 400);

  // Chua dang nhap -> 401
  auto unauth = client_->Get("/api/users/bob/public-key");
  ASSERT_NE(unauth, nullptr);
  EXPECT_EQ(unauth->status, 401);
}

TEST_F(E2eApiTest, EndToEndEncryptedShareFullLifecycleAndCascadeDelete) {
  // 1. Alice ma hoa ten file va noi dung ghi chu theo khoi, tai len qua C1
  const crypto::SecureBytes nk = crypto::generate_note_key();
  const std::string raw_name = "ke-hoach-mat.pdf";
  const crypto::Bytes plain_name(raw_name.begin(), raw_name.end());
  const crypto::Bytes plain_content = crypto::random_bytes(300);  // nhieu khoi nho
  const std::string enc_name_b64 = crypto::base64url_encode(
      crypto::seal(nk, crypto::ByteView("filename"), plain_name));
  const crypto::Bytes encrypted_blob =
      crypto::encrypt_buffer(nk, plain_content, 64);

  const std::string note_id =
      create_uploaded_note(alice_, nk, enc_name_b64, encrypted_blob);
  ASSERT_FALSE(note_id.empty());

  // 2. Alice lay khoa cong khai cua Bob, doi chieu fingerprint, boc NK bang D1 va gui goi E2E
  auto pk_res = client_->Get("/api/users/bob/public-key", headers_for(alice_));
  ASSERT_NE(pk_res, nullptr);
  ASSERT_EQ(pk_res->status, 200);
  const crypto::Bytes bob_pk = crypto::base64url_decode(
      json::parse(pk_res->body)["public_key"].get<std::string>());
  ASSERT_TRUE(
      crypto::verify_fingerprint(bob_pk, crypto::fingerprint(bob_.public_key)));

  const crypto::E2eEnvelope sealed = crypto::e2e_seal_note_key(nk, bob_pk);
  const crypto::E2eWirePackage wire = crypto::e2e_to_wire(sealed);
  const json send_req{{"id", wire.msg_id},
                      {"note_id", note_id},
                      {"recipient", "bob"},
                      {"eph_pk", wire.eph_pk},
                      {"wrapped_nk", wire.wrapped_nk}};

  auto sent = client_->Post("/api/e2e/send", headers_for(alice_),
                            send_req.dump(), "application/json");
  ASSERT_NE(sent, nullptr);
  ASSERT_EQ(sent->status, 201) << sent->body;
  const json sent_json = json::parse(sent->body);
  EXPECT_EQ(sent_json["id"], wire.msg_id);
  EXPECT_EQ(sent_json["note_id"], note_id);
  EXPECT_EQ(sent_json["recipient"], "bob");

  // 3. Bob kiem tra hop thu nhan, tai blob ma hoa va giai ma bang khoa rieng X25519
  auto bob_inbox = client_->Get("/api/e2e/inbox", headers_for(bob_));
  ASSERT_NE(bob_inbox, nullptr);
  ASSERT_EQ(bob_inbox->status, 200) << bob_inbox->body;
  const json msgs = json::parse(bob_inbox->body)["messages"];
  ASSERT_EQ(msgs.size(), 1u);
  const json& msg = msgs.at(0);
  EXPECT_EQ(msg["id"], wire.msg_id);
  EXPECT_EQ(msg["note_id"], note_id);
  EXPECT_EQ(msg["sender"], "alice");
  EXPECT_EQ(msg["eph_pk"], wire.eph_pk);
  EXPECT_EQ(msg["wrapped_nk"], wire.wrapped_nk);
  EXPECT_EQ(msg["name_enc"], enc_name_b64);
  EXPECT_EQ(msg["size"], encrypted_blob.size());

  auto blob_res = client_->Get("/api/e2e/inbox/" + wire.msg_id + "/blob",
                               headers_for(bob_));
  ASSERT_NE(blob_res, nullptr);
  ASSERT_EQ(blob_res->status, 200);
  EXPECT_EQ(blob_res->get_header_value("Content-Type"),
            "application/octet-stream");

  const crypto::E2eEnvelope rx_env = crypto::e2e_from_wire(
      crypto::E2eWirePackage{msg["id"].get<std::string>(),
                             msg["eph_pk"].get<std::string>(),
                             msg["wrapped_nk"].get<std::string>()});
  const crypto::SecureBytes bob_nk =
      crypto::e2e_open_note_key(bob_.private_key, rx_env);

  const crypto::Bytes dec_name = crypto::open(
      bob_nk, crypto::ByteView("filename"),
      crypto::base64url_decode(msg["name_enc"].get<std::string>()));
  EXPECT_EQ(dec_name, plain_name);

  const crypto::Bytes rx_blob(blob_res->body.begin(), blob_res->body.end());
  const crypto::Bytes dec_content = crypto::decrypt_buffer(bob_nk, rx_blob);
  EXPECT_EQ(dec_content, plain_content);

  // 4. Charlie (nguoi thu 3) khong thay thu va tai blob phai nhan 404 (khong phai 403)
  auto charlie_inbox = client_->Get("/api/e2e/inbox", headers_for(charlie_));
  ASSERT_NE(charlie_inbox, nullptr);
  ASSERT_EQ(charlie_inbox->status, 200);
  EXPECT_EQ(json::parse(charlie_inbox->body)["messages"].size(), 0u);

  auto charlie_blob = client_->Get("/api/e2e/inbox/" + wire.msg_id + "/blob",
                                   headers_for(charlie_));
  ASSERT_NE(charlie_blob, nullptr);
  EXPECT_EQ(charlie_blob->status, 404);

  // Ngay ca Alice (nguoi gui) goi endpoint hop thu nhan cua goi gui cho Bob cung nhan 404
  auto alice_inbox_blob = client_->Get(
      "/api/e2e/inbox/" + wire.msg_id + "/blob", headers_for(alice_));
  ASSERT_NE(alice_inbox_blob, nullptr);
  EXPECT_EQ(alice_inbox_blob->status, 404);

  // 5. Alice xoa ghi chu -> e2e_msgs bi xoa theo (CASCADE) va Bob nhan 404
  auto deleted = client_->Delete("/api/notes/" + note_id, headers_for(alice_));
  ASSERT_NE(deleted, nullptr);
  ASSERT_EQ(deleted->status, 204);

  auto bob_inbox_after = client_->Get("/api/e2e/inbox", headers_for(bob_));
  ASSERT_NE(bob_inbox_after, nullptr);
  EXPECT_EQ(json::parse(bob_inbox_after->body)["messages"].size(), 0u);

  auto bob_blob_after = client_->Get("/api/e2e/inbox/" + wire.msg_id + "/blob",
                                     headers_for(bob_));
  ASSERT_NE(bob_blob_after, nullptr);
  EXPECT_EQ(bob_blob_after->status, 404);
}

TEST_F(E2eApiTest, RejectsIdorPendingNotesUnknownRecipientAndDuplicateMsgId) {
  const crypto::SecureBytes nk = crypto::generate_note_key();
  const std::string note_id = create_uploaded_note(
      alice_, nk, "enc-name", crypto::encrypt_buffer(nk, crypto::Bytes(10, 7)));
  ASSERT_FALSE(note_id.empty());

  const auto make_send_body = [&](const std::string& msg_id,
                                  const std::string& target_note_id,
                                  const std::string& recipient) {
    const auto env =
        crypto::e2e_seal_note_key(nk, charlie_.public_key, msg_id);
    const auto wire = crypto::e2e_to_wire(env);
    return json{{"id", wire.msg_id},
                {"note_id", target_note_id},
                {"recipient", recipient},
                {"eph_pk", wire.eph_pk},
                {"wrapped_nk", wire.wrapped_nk}};
  };

  // Bob co tinh gui ghi chu cua Alice cho Charlie (IDOR) -> 404
  auto idor = client_->Post(
      "/api/e2e/send", headers_for(bob_),
      make_send_body(crypto::new_e2e_msg_id(), note_id, "charlie").dump(),
      "application/json");
  ASSERT_NE(idor, nullptr);
  EXPECT_EQ(idor->status, 404);

  // Alice tao metadata nhung chua upload blob (pending_blob, size_bytes = -1) -> 404
  const std::string pending_id = crypto::new_object_id();
  const json pending_meta{
      {"id", pending_id},
      {"enc_name", "pending"},
      {"wrapped_nk",
       crypto::base64url_encode(crypto::wrap_note_key(alice_.uk, nk, pending_id))}};
  auto pending_created = client_->Post("/api/notes", headers_for(alice_),
                                       pending_meta.dump(), "application/json");
  ASSERT_NE(pending_created, nullptr);
  ASSERT_EQ(pending_created->status, 201);

  auto send_pending = client_->Post(
      "/api/e2e/send", headers_for(alice_),
      make_send_body(crypto::new_e2e_msg_id(), pending_id, "charlie").dump(),
      "application/json");
  ASSERT_NE(send_pending, nullptr);
  EXPECT_EQ(send_pending->status, 404);

  // Nguoi nhan khong ton tai -> 404
  auto missing_recipient = client_->Post(
      "/api/e2e/send", headers_for(alice_),
      make_send_body(crypto::new_e2e_msg_id(), note_id, "ghost_user").dump(),
      "application/json");
  ASSERT_NE(missing_recipient, nullptr);
  EXPECT_EQ(missing_recipient->status, 404);

  // Trung msg_id -> 409
  const std::string dup_msg_id = crypto::new_e2e_msg_id();
  const json valid_body = make_send_body(dup_msg_id, note_id, "charlie");
  auto first_send = client_->Post("/api/e2e/send", headers_for(alice_),
                                  valid_body.dump(), "application/json");
  ASSERT_NE(first_send, nullptr);
  ASSERT_EQ(first_send->status, 201);

  auto second_send = client_->Post("/api/e2e/send", headers_for(alice_),
                                   valid_body.dump(), "application/json");
  ASSERT_NE(second_send, nullptr);
  EXPECT_EQ(second_send->status, 409);
}

TEST_F(E2eApiTest, ValidatesAuthenticationMediaTypesAndPayloadFormats) {
  const crypto::SecureBytes nk = crypto::generate_note_key();
  const std::string note_id = create_uploaded_note(
      alice_, nk, "enc-name", crypto::encrypt_buffer(nk, crypto::Bytes(4, 1)));
  ASSERT_FALSE(note_id.empty());

  const auto wire =
      crypto::e2e_to_wire(crypto::e2e_seal_note_key(nk, bob_.public_key));
  const json good{{"id", wire.msg_id},
                  {"note_id", note_id},
                  {"recipient", "bob"},
                  {"eph_pk", wire.eph_pk},
                  {"wrapped_nk", wire.wrapped_nk}};

  // Chua xac thuc -> 401 tren tat ca cac route E2E
  auto unauth_send =
      client_->Post("/api/e2e/send", good.dump(), "application/json");
  ASSERT_NE(unauth_send, nullptr);
  EXPECT_EQ(unauth_send->status, 401);

  auto unauth_inbox = client_->Get("/api/e2e/inbox");
  ASSERT_NE(unauth_inbox, nullptr);
  EXPECT_EQ(unauth_inbox->status, 401);

  auto unauth_blob =
      client_->Get("/api/e2e/inbox/" + wire.msg_id + "/blob");
  ASSERT_NE(unauth_blob, nullptr);
  EXPECT_EQ(unauth_blob->status, 401);

  // Sai Content-Type -> 415
  auto wrong_ct = client_->Post("/api/e2e/send", headers_for(alice_),
                                good.dump(), "text/plain");
  ASSERT_NE(wrong_ct, nullptr);
  EXPECT_EQ(wrong_ct->status, 415);

  // JSON hong hoac thieu truong -> 400
  auto bad_json = client_->Post("/api/e2e/send", headers_for(alice_), "{bad",
                                "application/json");
  ASSERT_NE(bad_json, nullptr);
  EXPECT_EQ(bad_json->status, 400);

  // Sai msg_id, note_id, recipient, eph_pk (ke ca diem bac thap toan 0), wrapped_nk -> 400
  json bad = good;
  bad["id"] = "../bad-id";
  EXPECT_EQ(client_->Post("/api/e2e/send", headers_for(alice_), bad.dump(),
                          "application/json")->status,
            400);

  bad = good;
  bad["note_id"] = "short";
  EXPECT_EQ(client_->Post("/api/e2e/send", headers_for(alice_), bad.dump(),
                          "application/json")->status,
            400);

  bad = good;
  bad["recipient"] = "a!";
  EXPECT_EQ(client_->Post("/api/e2e/send", headers_for(alice_), bad.dump(),
                          "application/json")->status,
            400);

  bad = good;
  bad["eph_pk"] = crypto::base64url_encode(crypto::Bytes(32, 0));  // diem bac thap toan 0
  EXPECT_EQ(client_->Post("/api/e2e/send", headers_for(alice_), bad.dump(),
                          "application/json")->status,
            400);

  bad = good;
  bad["wrapped_nk"] = crypto::base64url_encode(crypto::Bytes(59, 1));
  EXPECT_EQ(client_->Post("/api/e2e/send", headers_for(alice_), bad.dump(),
                          "application/json")->status,
            400);

  // Tai blob voi msg_id sai dinh dang -> 400; msg_id dung dinh dang nhung khong ton tai -> 404
  auto bad_blob_id =
      client_->Get("/api/e2e/inbox/not-canonical/blob", headers_for(bob_));
  ASSERT_NE(bad_blob_id, nullptr);
  EXPECT_EQ(bad_blob_id->status, 400);

  auto missing_blob_id = client_->Get(
      "/api/e2e/inbox/" + crypto::new_e2e_msg_id() + "/blob", headers_for(bob_));
  ASSERT_NE(missing_blob_id, nullptr);
  EXPECT_EQ(missing_blob_id->status, 404);
}

bool exec_sql(server_db::Database& db, const std::string& sql) {
  return db.with_db([&](sqlite3* conn) {
    return sqlite3_exec(conn, sql.c_str(), nullptr, nullptr, nullptr) ==
           SQLITE_OK;
  });
}

TEST_F(E2eApiTest, DatabaseErrorsReturn500InsteadOf404) {
  ASSERT_TRUE(exec_sql(*db_, "ALTER TABLE e2e_msgs RENAME TO e2e_msgs_broken;"));
  auto inbox = client_->Get("/api/e2e/inbox", headers_for(bob_));
  ASSERT_NE(inbox, nullptr);
  EXPECT_EQ(inbox->status, 500);
  auto blob = client_->Get("/api/e2e/inbox/" + crypto::new_e2e_msg_id() + "/blob",
                           headers_for(bob_));
  ASSERT_NE(blob, nullptr);
  EXPECT_EQ(blob->status, 500);
  EXPECT_EQ(json::parse(blob->body)["error"], "database_error");

  ASSERT_TRUE(exec_sql(*db_, "ALTER TABLE users RENAME TO users_broken;"));
  auto key = client_->Get("/api/users/bob/public-key", headers_for(alice_));
  ASSERT_NE(key, nullptr);
  EXPECT_EQ(key->status, 500);
}

TEST_F(E2eApiTest, InboxIsNewestFirstAndDamagedBlobIsNotServed) {
  const crypto::SecureBytes nk = crypto::generate_note_key();
  const std::string note_id = create_uploaded_note(
      alice_, nk, "enc-name", crypto::encrypt_buffer(nk, crypto::Bytes(10, 7)));
  ASSERT_FALSE(note_id.empty());

  std::vector<std::string> ids;
  for (int i = 0; i < 3; ++i) {
    const auto wire =
        crypto::e2e_to_wire(crypto::e2e_seal_note_key(nk, bob_.public_key));
    const json body{{"id", wire.msg_id},
                    {"note_id", note_id},
                    {"recipient", "bob"},
                    {"eph_pk", wire.eph_pk},
                    {"wrapped_nk", wire.wrapped_nk}};
    auto sent = client_->Post("/api/e2e/send", headers_for(alice_), body.dump(),
                              "application/json");
    ASSERT_NE(sent, nullptr);
    ASSERT_EQ(sent->status, 201);
    ids.push_back(wire.msg_id);
  }
  // Dat thoi gian co dinh de khong phu thuoc dong ho: thu tu mong doi 1, 2, 0.
  const int times[] = {100, 300, 200};
  for (int i = 0; i < 3; ++i) {
    ASSERT_TRUE(exec_sql(*db_, "UPDATE e2e_msgs SET created_at = " +
                                   std::to_string(times[i]) + " WHERE id = '" +
                                   ids[i] + "';"));
  }
  auto inbox = client_->Get("/api/e2e/inbox", headers_for(bob_));
  ASSERT_NE(inbox, nullptr);
  const json msgs = json::parse(inbox->body)["messages"];
  ASSERT_EQ(msgs.size(), 3u);
  EXPECT_EQ(msgs[0]["id"], ids[1]);
  EXPECT_EQ(msgs[1]["id"], ids[2]);
  EXPECT_EQ(msgs[2]["id"], ids[0]);

  const auto path = db_->blob_path_for(note_id);
  ASSERT_TRUE(path.has_value());
  const std::string url = "/api/e2e/inbox/" + ids[0] + "/blob";
  std::filesystem::resize_file(*path, std::filesystem::file_size(*path) - 1);
  auto truncated = client_->Get(url, headers_for(bob_));
  ASSERT_NE(truncated, nullptr);
  EXPECT_EQ(truncated->status, 404);
  EXPECT_EQ(json::parse(truncated->body)["error"], "blob_not_found");

  ASSERT_TRUE(std::filesystem::remove(*path));
  auto missing = client_->Get(url, headers_for(bob_));
  ASSERT_NE(missing, nullptr);
  EXPECT_EQ(missing->status, 404);
}

// Noi that voi A2: dang ky, dang nhap, roi dung JWT cho toan bo luong D2.
TEST(E2eWithA2, RegisterLoginShareAndDecryptUsingRealJwt) {
  const auto dir = std::filesystem::temp_directory_path() /
                   ("noteshare_d2_a2_" + crypto::new_object_id());
  {
    server_db::Database db;
    std::string error;
    ASSERT_TRUE(db.open((dir / "test.db").string(), (dir / "blobs").string(),
                        error))
        << error;
    server_auth::AuthService auth(db, {"test-pepper", std::string(32, 'k'), 3600});
    httplib::Server server;
    const server_api::Authenticator require_auth =
        [&auth](const httplib::Request& req) -> std::optional<std::string> {
      const auto r = auth.authenticate_request(req, true);
      if (!r.ok) return std::nullopt;
      return r.user_id;
    };
    auth.register_routes(server);
    server_api::register_note_routes(server, db, require_auth);
    server_api::register_e2e_routes(server, db, require_auth);
    const int port = server.bind_to_any_port("127.0.0.1");
    ASSERT_GT(port, 0);
    std::thread thread([&server] { server.listen_after_bind(); });
    server.wait_until_ready();
    struct StopServer {
      httplib::Server& server;
      std::thread& thread;
      ~StopServer() {
        server.stop();
        thread.join();
      }
    } stop{server, thread};
    httplib::Client client("127.0.0.1", port);

    // Dang ky + dang nhap, tra ve header Bearer.
    const auto sign_in = [&](const std::string& name,
                             const crypto::RegistrationRequest& r) {
      const std::string auth_key = crypto::base64url_encode(r.auth_key);
      const json reg{
          {"user_id", r.user_id},
          {"username", name},
          {"salt", crypto::base64url_encode(r.salt)},
          {"auth_key", auth_key},
          {"public_key", crypto::base64url_encode(r.public_key)},
          {"wrapped_uk", crypto::base64url_encode(r.wrapped_uk)},
          {"wrapped_private_key",
           crypto::base64url_encode(r.wrapped_private_key)}};
      auto created =
          client.Post("/api/auth/register", reg.dump(), "application/json");
      EXPECT_TRUE(created && created->status == 201);
      const json login{{"username", name}, {"auth_key", auth_key}};
      auto res = client.Post("/api/auth/login", login.dump(), "application/json");
      EXPECT_TRUE(res && res->status == 200);
      if (!res || res->status != 200) return httplib::Headers{};
      return httplib::Headers{
          {"Authorization",
           "Bearer " + json::parse(res->body)["token"].get<std::string>()}};
    };
    const auto alice = crypto::create_account("alice password");
    const auto bob = crypto::create_account("bob password");
    const auto alice_auth = sign_in("alice", alice.request);
    const auto bob_auth = sign_in("bob", bob.request);
    ASSERT_FALSE(alice_auth.empty());
    ASSERT_FALSE(bob_auth.empty());

    const auto nk = crypto::generate_note_key();
    const auto note_id = crypto::new_object_id();
    const crypto::Bytes plain = crypto::random_bytes(1000);
    const crypto::Bytes enc = crypto::encrypt_buffer(nk, plain);
    const json meta{{"id", note_id},
                    {"enc_name", "enc-name"},
                    {"wrapped_nk", crypto::base64url_encode(crypto::wrap_note_key(
                                       alice.account.uk, nk, note_id))}};
    auto created =
        client.Post("/api/notes", alice_auth, meta.dump(), "application/json");
    ASSERT_TRUE(created && created->status == 201);
    auto uploaded = client.Put("/api/notes/" + note_id + "/blob", alice_auth,
                               std::string(enc.begin(), enc.end()),
                               "application/octet-stream");
    ASSERT_TRUE(uploaded && uploaded->status == 204);

    auto key = client.Get("/api/users/bob/public-key", alice_auth);
    ASSERT_TRUE(key && key->status == 200);
    const auto bob_pk = crypto::base64url_decode(
        json::parse(key->body)["public_key"].get<std::string>());
    ASSERT_TRUE(crypto::verify_fingerprint(
        bob_pk, crypto::fingerprint(bob.account.public_key)));
    const auto wire = crypto::e2e_to_wire(crypto::e2e_seal_note_key(nk, bob_pk));
    const json body{{"id", wire.msg_id},
                    {"note_id", note_id},
                    {"recipient", "bob"},
                    {"eph_pk", wire.eph_pk},
                    {"wrapped_nk", wire.wrapped_nk}};
    auto sent =
        client.Post("/api/e2e/send", alice_auth, body.dump(), "application/json");
    ASSERT_TRUE(sent && sent->status == 201);

    auto inbox = client.Get("/api/e2e/inbox", bob_auth);
    ASSERT_TRUE(inbox && inbox->status == 200);
    const json msgs = json::parse(inbox->body)["messages"];
    ASSERT_EQ(msgs.size(), 1u);
    EXPECT_EQ(msgs[0]["sender"], "alice");
    auto blob = client.Get("/api/e2e/inbox/" + wire.msg_id + "/blob", bob_auth);
    ASSERT_TRUE(blob && blob->status == 200);
    const auto got_nk = crypto::e2e_open_note_key(
        bob.account.private_key,
        crypto::e2e_from_wire({msgs[0]["id"].get<std::string>(),
                               msgs[0]["eph_pk"].get<std::string>(),
                               msgs[0]["wrapped_nk"].get<std::string>()}));
    EXPECT_EQ(crypto::decrypt_buffer(
                  got_nk, crypto::Bytes(blob->body.begin(), blob->body.end())),
              plain);

    // Token bi sua -> 401
    auto forged = client.Get(
        "/api/e2e/inbox",
        httplib::Headers{{"Authorization", "Bearer " + std::string("a.b.c")}});
    ASSERT_TRUE(forged);
    EXPECT_EQ(forged->status, 401);
  }
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
}

}  // namespace
