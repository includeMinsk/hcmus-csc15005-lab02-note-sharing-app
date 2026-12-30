// D2 (client): gui/nhan/fingerprint, chay voi server THAT (A1 + A2 + C1 + D2) qua HTTP.
// Cac ca tan cong dong vai server doc hai bang cach sua thang CSDL hoac tep blob.
#include <gtest/gtest.h>
#include <httplib.h>
#include <sqlite3.h>

#include <fstream>
#include <iterator>
#include <memory>
#include <thread>

#include "auth.h"
#include "auth_flow.h"
#include "crypto/crypto.h"
#include "db.h"
#include "e2e_api.h"
#include "e2e_client.h"
#include "notes_api.h"
#include "notes_client.h"

namespace {

namespace fs = std::filesystem;
using namespace client;

std::string read_all(const fs::path& p) {
  std::ifstream in(p, std::ios::binary);
  return std::string(std::istreambuf_iterator<char>(in), {});
}

struct User {
  std::string name;
  crypto::UnlockedAccount account;
  Session session;
  ApiClient api() const { return make_api_client(session); }
};

class E2eClientTest : public ::testing::Test {
 protected:
  void SetUp() override {
    dir_ = fs::temp_directory_path() / ("noteshare_d2cli_" + crypto::new_object_id());
    std::string err;
    ASSERT_TRUE(db_.open((dir_ / "t.db").string(), (dir_ / "blobs").string(), err)) << err;
    auth_ = std::make_unique<server_auth::AuthService>(
        db_, server_auth::AuthConfig{std::string(32, 'p'), std::string(32, 'j'), 3600});
    const server_api::Authenticator require_auth =
        [this](const httplib::Request& req) -> std::optional<std::string> {
      const auto r = auth_->authenticate_request(req, true);
      if (!r.ok) return std::nullopt;
      return r.user_id;
    };
    auth_->register_routes(server_);
    server_api::register_note_routes(server_, db_, require_auth);
    server_api::register_e2e_routes(server_, db_, require_auth);
    const int port = server_.bind_to_any_port("127.0.0.1");
    ASSERT_GT(port, 0);
    url_ = "http://127.0.0.1:" + std::to_string(port);
    thread_ = std::thread([this] { server_.listen_after_bind(); });
    server_.wait_until_ready();
    alice_ = sign_up("alice");
    bob_ = sign_up("bob");
  }

  void TearDown() override {
    server_.stop();
    if (thread_.joinable()) thread_.join();
    auth_.reset();
    std::error_code ec;
    fs::remove_all(dir_, ec);
  }

  User sign_up(const std::string& name) {
    const std::string pw = "password of " + name;
    const ApiClient api(url_);
    register_account(api, name, pw);
    User u{name, {}, login(api, name, pw)};
    u.account = unlock_session_keys(u.session, pw);
    return u;
  }

  fs::path write(const std::string& name, const std::string& data) {
    const fs::path p = dir_ / fs::u8path(name);
    std::ofstream(p, std::ios::binary) << data;
    return p;
  }

  // Alice tai tep len roi gui cho Bob. Tra ve msg_id.
  std::string send_to_bob(const std::string& name, const std::string& data) {
    note_id_ = upload_file(alice_.api(), alice_.account.uk, write(name, data));
    return send_note(alice_.api(), alice_.account.uk, note_id_,
                     fetch_public_key(alice_.api(), "bob"));
  }

  void sql(const std::string& text) {
    db_.with_db([&](sqlite3* c) {
      EXPECT_EQ(sqlite3_exec(c, text.c_str(), nullptr, nullptr, nullptr), SQLITE_OK)
          << sqlite3_errmsg(c);
    });
  }

  void expect_receive_fails(const std::string& msg_id) {
    const fs::path out = dir_ / "should_not_exist";
    EXPECT_THROW(receive_note(bob_.api(), bob_.account.private_key, msg_id, out, false),
                 ClientError);
    EXPECT_FALSE(fs::exists(out));
    for (const auto& e : fs::directory_iterator(dir_)) EXPECT_NE(e.path().extension(), ".part");
  }

  fs::path dir_;
  server_db::Database db_;
  std::unique_ptr<server_auth::AuthService> auth_;
  httplib::Server server_;
  std::thread thread_;
  std::string url_;
  std::string note_id_;
  User alice_, bob_;
};

TEST_F(E2eClientTest, SendInboxReceiveRoundTrip) {
  const std::string name = "ghi ch\xc3\xba.txt";
  const std::string data(200000, 'A');  // nhieu khoi 64 KiB
  const std::string msg_id = send_to_bob(name, data);

  const auto inbox = list_inbox(bob_.api());
  ASSERT_EQ(inbox.size(), 1u);
  EXPECT_EQ(inbox[0].id, msg_id);
  EXPECT_EQ(inbox[0].note_id, note_id_);
  EXPECT_EQ(inbox[0].sender, "alice");
  EXPECT_EQ(message_name(bob_.account.private_key, inbox[0]), name);

  const fs::path out = dir_ / "received.txt";
  EXPECT_EQ(receive_note(bob_.api(), bob_.account.private_key, msg_id, out, false), out);
  EXPECT_EQ(read_all(out), data);
  // Khong ghi de neu khong co --force
  EXPECT_THROW(receive_note(bob_.api(), bob_.account.private_key, msg_id, out, false), ClientError);
  EXPECT_NO_THROW(receive_note(bob_.api(), bob_.account.private_key, msg_id, out, true));

  // Nguoi thu ba khong thay thu, va co lay duoc goi cung khong mo duoc.
  const User charlie = sign_up("charlie");
  EXPECT_TRUE(list_inbox(charlie.api()).empty());
  EXPECT_THROW(receive_note(charlie.api(), charlie.account.private_key, msg_id, dir_ / "c", false),
               ClientError);
  EXPECT_THROW(message_name(charlie.account.private_key, inbox[0]), crypto::Error);
}

TEST_F(E2eClientTest, SendRejectsUnknownRecipientAndForeignNote) {
  const std::string note = upload_file(alice_.api(), alice_.account.uk, write("a.txt", "x"));
  EXPECT_THROW(fetch_public_key(alice_.api(), "nobody"), ApiError);
  EXPECT_THROW(fetch_public_key(alice_.api(), "../notes"), ClientError);
  // Bob khong gui duoc ghi chu cua Alice.
  EXPECT_THROW(send_note(bob_.api(), bob_.account.uk, note, fetch_public_key(bob_.api(), "alice")),
               ApiError);
  EXPECT_TRUE(list_inbox(alice_.api()).empty());
}

TEST_F(E2eClientTest, FirstUseNeedsConfirmationThenIsRemembered) {
  const KnownKeys known(dir_ / "known_keys.json");
  const RecipientKey bob = fetch_public_key(alice_.api(), "bob");
  EXPECT_EQ(bob.fingerprint, crypto::fingerprint(bob_.account.public_key));

  int asked = 0;
  const auto answer = [&](bool yes) {
    return [&asked, yes](const RecipientKey&) {
      ++asked;
      return yes;
    };
  };
  EXPECT_THROW(require_trusted_key(bob, url_, known, "", nullptr), ClientError);
  EXPECT_THROW(require_trusted_key(bob, url_, known, "", answer(false)), ClientError);
  EXPECT_FALSE(known.find(url_, "bob").has_value());  // tu choi thi khong luu

  EXPECT_NO_THROW(require_trusted_key(bob, url_, known, "", answer(true)));
  EXPECT_EQ(asked, 2);
  EXPECT_NO_THROW(require_trusted_key(bob, url_, known, "", nullptr));  // da nho, khong hoi nua
  EXPECT_FALSE(known.find("http://other:8080", "bob").has_value());     // tach theo server
  EXPECT_FALSE(known.find(url_, "alice").has_value());
}

TEST_F(E2eClientTest, SwappedPublicKeyIsDetected) {
  const KnownKeys known(dir_ / "known_keys.json");
  const std::string real_fp = crypto::fingerprint(bob_.account.public_key);
  const auto must_not_ask = [](const RecipientKey&) {
    ADD_FAILURE() << "khong duoc hoi khi khoa da thay doi";
    return true;
  };

  // Server doc hai phat khoa cua no thay cho khoa cua Bob.
  const auto mitm = crypto::x25519_generate();
  sql("UPDATE users SET public_key = '" + crypto::base64url_encode(mitm.public_key) +
      "' WHERE username = 'bob';");
  const RecipientKey fake = fetch_public_key(alice_.api(), "bob");
  EXPECT_THROW(require_trusted_key(fake, url_, known, real_fp, must_not_ask), ClientError);
  EXPECT_FALSE(known.find(url_, "bob").has_value());

  // Da xac nhan khoa that tu truoc, sau do server moi trao khoa.
  known.save(url_, "bob", real_fp);
  EXPECT_THROW(require_trusted_key(fake, url_, known, "", must_not_ask), ClientError);
  EXPECT_EQ(known.find(url_, "bob"), real_fp);

  // Bob doi khoa that: nguoi dung dua fingerprint moi thi cap nhat.
  EXPECT_NO_THROW(require_trusted_key(fake, url_, known, fake.fingerprint, nullptr));
  EXPECT_EQ(known.find(url_, "bob"), fake.fingerprint);
}

TEST_F(E2eClientTest, CorruptedKnownKeysFileIsNotTreatedAsFirstUse) {
  const KnownKeys known(write("known_keys.json", "{hong"));
  const RecipientKey bob = fetch_public_key(alice_.api(), "bob");
  EXPECT_THROW(require_trusted_key(bob, url_, known, "", [](const RecipientKey&) { return true; }),
               ClientError);
}

TEST_F(E2eClientTest, TamperedMessageOrBlobIsRejectedAndLeavesNoFile) {
  const std::string first = send_to_bob("a.txt", std::string(100000, 'a'));
  const std::string first_note = note_id_;
  const std::string second = send_to_bob("b.txt", std::string(100000, 'b'));

  // Tro thu sang ghi chu khac
  sql("UPDATE e2e_msgs SET note_id = '" + note_id_ + "' WHERE id = '" + first + "';");
  expect_receive_fails(first);
  sql("UPDATE e2e_msgs SET note_id = '" + first_note + "' WHERE id = '" + first + "';");

  // Trao NK da boc giua hai thu
  sql("UPDATE e2e_msgs SET wrapped_nk = (SELECT wrapped_nk FROM e2e_msgs WHERE id = '" + second +
      "') WHERE id = '" + first + "';");
  expect_receive_fails(first);

  // Sua byte cuoi cua blob
  const fs::path blob = *db_.blob_path_for(note_id_);
  std::string bytes = read_all(blob);
  bytes.back() = static_cast<char>(bytes.back() ^ 1);
  std::ofstream(blob, std::ios::binary | std::ios::trunc) << bytes;
  expect_receive_fails(second);
}

TEST_F(E2eClientTest, SenderCannotChooseOutputPath) {
  // Nguoi gui doc hai dat ten tep co duong dan (bo qua kiem tra cua upload_file).
  const crypto::SecureBytes nk = crypto::generate_note_key();
  const std::string note = crypto::new_object_id();
  const crypto::Bytes blob = crypto::encrypt_buffer(nk, crypto::Bytes(10, 1));
  upload_note(alice_.api(), note, encrypt_name(nk, note, "../evil.txt"),
              crypto::base64url_encode(crypto::wrap_note_key(alice_.account.uk, nk, note)),
              std::string(blob.begin(), blob.end()));
  const std::string msg = send_note(alice_.api(), alice_.account.uk, note,
                                    fetch_public_key(alice_.api(), "bob"));
  EXPECT_THROW(receive_note(bob_.api(), bob_.account.private_key, msg, {}, false), ClientError);
  EXPECT_NO_THROW(receive_note(bob_.api(), bob_.account.private_key, msg, dir_ / "ok", false));
}

TEST(E2eClientInput, RejectsHostileServerResponses) {
  httplib::Server evil;
  evil.Get("/api/e2e/inbox", [](const httplib::Request&, httplib::Response& res) {
    const std::string id = crypto::new_object_id();
    // Ten nguoi gui chua ma dieu khien terminal
    const nlohmann::json m{{"id", id}, {"note_id", id}, {"sender", "bob\x1b[2J"}, {"eph_pk", "x"},
                           {"wrapped_nk", "x"}, {"name_enc", "x"}, {"size", 1}, {"created_at", 1}};
    res.set_content(nlohmann::json{{"messages", {m}}}.dump(), "application/json");
  });
  evil.Get("/api/users/bob/public-key", [](const httplib::Request&, httplib::Response& res) {
    const nlohmann::json j{{"username", "charlie"},
                           {"public_key", crypto::base64url_encode(crypto::Bytes(32, 9))}};
    res.set_content(j.dump(), "application/json");
  });
  const int port = evil.bind_to_any_port("127.0.0.1");
  std::thread t([&] { evil.listen_after_bind(); });
  evil.wait_until_ready();
  const ApiClient api("http://127.0.0.1:" + std::to_string(port));
  EXPECT_THROW(list_inbox(api), ClientError);
  EXPECT_THROW(fetch_public_key(api, "bob"), ClientError);
  evil.stop();
  t.join();
}

}  // namespace
