// Kiem thu tich hop: client A3 + B2 noi chuyen voi server THAT (A1 + A2) qua HTTP tren localhost.
#include <gtest/gtest.h>

#include <atomic>
#include <filesystem>
#include <httplib.h>
#include <memory>
#include <thread>

#include "api_client.h"
#include "auth.h"
#include "auth_flow.h"
#include "crypto/crypto.h"
#include "db.h"

namespace fs = std::filesystem;
using namespace client;

namespace {

// Server that: SQLite tam + AuthService cua A2, lang nghe cong ngau nhien tren 127.0.0.1.
class RealServer {
 public:
  RealServer() {
    dir_ = fs::temp_directory_path() / ("noteshare_a3_srv_" + crypto::new_object_id());
    std::string err;
    if (!db_.open((dir_ / "t.db").string(), (dir_ / "blobs").string(), err)) throw std::runtime_error(err);
    auth_ = std::make_unique<server_auth::AuthService>(
        db_, server_auth::AuthConfig{"test-pepper-secret-0123456789abcdef",
                                     "test-jwt-secret-0123456789abcdef0123456789", 3600});
    auth_->register_routes(svr_);
    port_ = svr_.bind_to_any_port("127.0.0.1");
    thread_ = std::thread([this] { svr_.listen_after_bind(); });
    svr_.wait_until_ready();
  }
  ~RealServer() {
    svr_.stop();
    if (thread_.joinable()) thread_.join();
    auth_.reset();
    std::error_code ec;
    fs::remove_all(dir_, ec);
  }
  std::string url() const { return "http://127.0.0.1:" + std::to_string(port_); }
  server_auth::AuthService& auth() { return *auth_; }

 private:
  fs::path dir_;
  server_db::Database db_;
  std::unique_ptr<server_auth::AuthService> auth_;
  httplib::Server svr_;
  int port_ = 0;
  std::thread thread_;
};

std::string unique_username() { return "u" + crypto::new_object_id().substr(0, 12); }

}  // namespace

class A3Flow : public ::testing::Test {
 protected:
  static void SetUpTestSuite() { server_ = std::make_unique<RealServer>(); }
  static void TearDownTestSuite() { server_.reset(); }
  static std::unique_ptr<RealServer> server_;
};
std::unique_ptr<RealServer> A3Flow::server_;

TEST_F(A3Flow, RegisterThenLoginRecoversTheSameKeys) {
  const ApiClient api(server_->url());
  const std::string name = unique_username();
  const std::string pw = "correct horse battery";

  const crypto::UnlockedAccount reg = register_account(api, name, pw);
  const Session s = login(api, name, pw);

  EXPECT_EQ(s.username, name);
  EXPECT_EQ(s.user_id, reg.user_id);
  EXPECT_EQ(s.server_url, server_->url());

  std::string err;
  const auto verified = server_->auth().verify_jwt(s.token, err);  // server chap nhan token
  ASSERT_TRUE(verified.has_value()) << err;
  EXPECT_EQ(*verified, s.user_id);

  const crypto::UnlockedAccount again = unlock_session_keys(s, pw);  // khong goi mang
  EXPECT_TRUE(crypto::constant_time_equal(again.uk, reg.uk));
  EXPECT_TRUE(crypto::constant_time_equal(again.private_key, reg.private_key));
  EXPECT_EQ(again.public_key, reg.public_key);

  EXPECT_THROW(unlock_session_keys(s, pw + "x"), ClientError);  // sai mat khau
}

TEST_F(A3Flow, WrongPasswordAndUnknownUserLookIdentical) {
  const ApiClient api(server_->url());
  const std::string name = unique_username();
  register_account(api, name, "right-password-1");

  std::string wrong_pw_code, unknown_code;
  int wrong_pw_status = 0, unknown_status = 0;
  try {
    login(api, name, "wrong-password-1");
    FAIL();
  } catch (const ApiError& e) {
    wrong_pw_code = e.code();
    wrong_pw_status = e.http_status();
  }
  try {
    login(api, unique_username(), "whatever-password");
    FAIL();
  } catch (const ApiError& e) {
    unknown_code = e.code();
    unknown_status = e.http_status();
  }
  EXPECT_EQ(wrong_pw_status, 401);
  EXPECT_EQ(wrong_pw_code, "invalid_credentials");
  EXPECT_EQ(unknown_status, wrong_pw_status);  // khong lo ten dang nhap nao ton tai
  EXPECT_EQ(unknown_code, wrong_pw_code);
}

TEST_F(A3Flow, DuplicateUsernameIsRejected) {
  const ApiClient api(server_->url());
  const std::string name = unique_username();
  register_account(api, name, "first-password-1");
  try {
    register_account(api, name, "second-password-1");
    FAIL();
  } catch (const ApiError& e) {
    EXPECT_EQ(e.http_status(), 409);
    EXPECT_EQ(e.code(), "duplicate_username");
  }
}

TEST_F(A3Flow, ClientSideChecksHappenBeforeAnyNetworkCall) {
  const ApiClient dead("http://127.0.0.1:1");  // neu co goi mang se thanh network_error thay vi ClientError thuong
  EXPECT_THROW(register_account(dead, "ab", "long-enough-pw"), ClientError);
  EXPECT_THROW(register_account(dead, "valid_name", "short"), ClientError);
  try {
    register_account(dead, "valid_name", "short");
  } catch (const ApiError&) {
    FAIL() << "khong duoc goi mang khi mat khau qua ngan";
  } catch (const ClientError&) {
  }
}

TEST_F(A3Flow, SavedSessionWorksForLaterCommands) {
  const ApiClient api(server_->url());
  const std::string name = unique_username();
  register_account(api, name, "persist-password-1");

  const fs::path dir = fs::temp_directory_path() / ("noteshare_a3_flow_" + crypto::new_object_id());
  const SessionStore store(dir / "session.json");
  store.save(login(api, name, "persist-password-1"));

  const Session s = require_session(store);  // mo phong mot lan chay CLI khac
  const ApiClient authed = make_api_client(s);
  EXPECT_EQ(authed.base_url(), server_->url());
  const crypto::UnlockedAccount acc = unlock_session_keys(s, "persist-password-1");

  // Khoa mo duoc dung de boc/mo NK nhu B3 se lam.
  const std::string note_id = crypto::new_object_id();
  const crypto::SecureBytes nk = crypto::generate_note_key();
  const crypto::Bytes wrapped = crypto::wrap_note_key(acc.uk, nk, note_id);
  EXPECT_TRUE(crypto::constant_time_equal(crypto::unwrap_note_key(acc.uk, wrapped, note_id), nk));
  fs::remove_all(dir);
}

// ---- Server do tham so KDF yeu: client phai tu choi truoc khi gui auth_key ----
TEST(A3Security, RefusesDowngradedKdfParametersFromServer) {
  std::atomic<int> login_calls{0};
  httplib::Server evil;
  evil.Get("/api/auth/salt", [](const httplib::Request&, httplib::Response& res) {
    const nlohmann::json j = {{"salt", crypto::base64url_encode(crypto::random_bytes(16))},
                              {"kdf_m_kib", 8}, {"kdf_t", 1}, {"kdf_p", 1}};  // cuc yeu
    res.set_content(j.dump(), "application/json");
  });
  evil.Post("/api/auth/login", [&](const httplib::Request&, httplib::Response& res) {
    ++login_calls;
    res.status = 500;
  });
  const int port = evil.bind_to_any_port("127.0.0.1");
  std::thread t([&] { evil.listen_after_bind(); });
  evil.wait_until_ready();

  const ApiClient api("http://127.0.0.1:" + std::to_string(port));
  EXPECT_THROW(login(api, "victim_user", "some-password-1"), ClientError);
  EXPECT_EQ(login_calls.load(), 0);  // auth_key khong bao gio roi may client

  evil.stop();
  t.join();
}

TEST(A3Security, RejectsMalformedServerResponses) {
  httplib::Server odd;
  odd.Get("/api/auth/salt", [](const httplib::Request&, httplib::Response& res) {
    res.set_content(R"({"salt":"***","kdf_m_kib":65536,"kdf_t":3,"kdf_p":1})", "application/json");
  });
  const int port = odd.bind_to_any_port("127.0.0.1");
  std::thread t([&] { odd.listen_after_bind(); });
  odd.wait_until_ready();

  const ApiClient api("http://127.0.0.1:" + std::to_string(port));
  EXPECT_THROW(login(api, "victim_user", "some-password-1"), ClientError);

  odd.stop();
  t.join();
}
