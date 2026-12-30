// Test HTTP cho POST /api/auth/register va /api/auth/login (A2).
#include <gtest/gtest.h>
#include <httplib.h>

#include <filesystem>
#include <memory>
#include <nlohmann/json.hpp>
#include <string>
#include <thread>

#include "auth.h"
#include "crypto/crypto.h"
#include "db.h"

namespace {

using json = nlohmann::json;

std::string b64(std::size_t size, std::uint8_t fill) {
  return crypto::base64url_encode(crypto::Bytes(size, fill));
}

json register_body(const std::string& username = "alice", std::uint8_t id = 1) {
  return json{{"user_id", b64(16, id)},
              {"username", username},
              {"salt", b64(16, 2)},
              {"auth_key", b64(32, 3)},
              {"public_key", b64(32, 4)},
              {"wrapped_uk", b64(60, 5)},
              {"wrapped_private_key", b64(60, 6)}};
}

json login_body(const std::string& username = "alice", std::uint8_t key = 3) {
  return json{{"username", username}, {"auth_key", b64(32, key)}};
}

class AuthHttpTest : public ::testing::Test {
 protected:
  void SetUp() override {
    dir_ = std::filesystem::temp_directory_path() /
           ("noteshare-auth-" + crypto::hex_encode(crypto::random_bytes(8)));
    std::filesystem::create_directories(dir_);
    db_ = std::make_unique<server_db::Database>();
    std::string err;
    ASSERT_TRUE(db_->open((dir_ / "notes.db").string(),
                          (dir_ / "blobs").string(), err))
        << err;
    auth_ = std::make_unique<server_auth::AuthService>(
        *db_, server_auth::AuthConfig{std::string(32, 'p'),
                                      std::string(32, 'j'), 3600});
    auth_->register_routes(server_);
    const int port = server_.bind_to_any_port("127.0.0.1");
    ASSERT_GT(port, 0);
    thread_ = std::thread([this] { server_.listen_after_bind(); });
    server_.wait_until_ready();
    client_ = std::make_unique<httplib::Client>("127.0.0.1", port);
    client_->set_read_timeout(30, 0);
  }

  void TearDown() override {
    server_.stop();
    if (thread_.joinable()) thread_.join();
    auth_.reset();
    db_.reset();  // dong SQLite truoc khi xoa file (bat buoc tren Windows)
    std::error_code ec;
    std::filesystem::remove_all(dir_, ec);
  }

  struct Reply {
    int status = -1;
    json body;
  };

  Reply post(const std::string& path, const std::string& raw) {
    auto res = client_->Post(path, raw, "application/json");
    if (!res) return {};
    return {res->status, json::parse(res->body, nullptr, false)};
  }
  Reply do_register(const json& body) {
    return post("/api/auth/register", body.dump());
  }
  Reply do_login(const json& body) {
    return post("/api/auth/login", body.dump());
  }

  std::filesystem::path dir_;
  std::unique_ptr<server_db::Database> db_;
  std::unique_ptr<server_auth::AuthService> auth_;
  httplib::Server server_;
  std::thread thread_;
  std::unique_ptr<httplib::Client> client_;
};

TEST_F(AuthHttpTest, RegisterThenLoginSucceeds) {
  const auto reg = do_register(register_body());
  ASSERT_EQ(reg.status, 201);
  EXPECT_EQ(reg.body["user_id"], b64(16, 1));

  const auto login = do_login(login_body());
  ASSERT_EQ(login.status, 200);
  EXPECT_EQ(login.body["user_id"], b64(16, 1));
  EXPECT_EQ(login.body["wrapped_uk"], b64(60, 5));
  EXPECT_EQ(login.body["wrapped_private_key"], b64(60, 6));
  std::string err;
  const auto sub = auth_->verify_jwt(login.body["token"], err);
  ASSERT_TRUE(sub.has_value()) << err;
  EXPECT_EQ(*sub, b64(16, 1));
}

TEST_F(AuthHttpTest, WrongPasswordAndUnknownUserLookTheSame) {
  ASSERT_EQ(do_register(register_body()).status, 201);
  const auto wrong = do_login(login_body("alice", 9));
  const auto unknown = do_login(login_body("nobody", 9));
  EXPECT_EQ(wrong.status, 401);
  EXPECT_EQ(unknown.status, 401);
  EXPECT_EQ(wrong.body, unknown.body);
}

TEST_F(AuthHttpTest, DuplicateUsernameAndUserIdReturn409) {
  ASSERT_EQ(do_register(register_body("alice", 1)).status, 201);
  const auto same_name = do_register(register_body("alice", 2));
  EXPECT_EQ(same_name.status, 409);
  EXPECT_EQ(same_name.body.value("error", ""), "duplicate_username");
  const auto same_id = do_register(register_body("bob", 1));
  EXPECT_EQ(same_id.status, 409);
  EXPECT_EQ(same_id.body.value("error", ""), "duplicate_user_id");
}

TEST_F(AuthHttpTest, RegisterMissingFieldReturns400) {
  for (const char* key : {"user_id", "username", "salt", "auth_key",
                          "public_key", "wrapped_uk", "wrapped_private_key"}) {
    auto body = register_body();
    body.erase(key);
    const auto reply = do_register(body);
    EXPECT_EQ(reply.status, 400) << key;
    EXPECT_EQ(reply.body.value("error", ""), "missing_fields") << key;
  }
}

TEST_F(AuthHttpTest, LoginMissingFieldReturns400) {
  for (const char* key : {"username", "auth_key"}) {
    auto body = login_body();
    body.erase(key);
    EXPECT_EQ(do_login(body).status, 400) << key;
  }
}

TEST_F(AuthHttpTest, InvalidJsonReturns400) {
  EXPECT_EQ(post("/api/auth/register", "{").status, 400);
  EXPECT_EQ(post("/api/auth/login", "{").status, 400);
}

TEST_F(AuthHttpTest, BadKdfParamsReturn400) {
  const json bad_values[] = {0,     -1,      1.5,         "3",
                             true,  nullptr, 4294967295u, 4294967296ull};
  for (const char* key : {"kdf_m_kib", "kdf_t", "kdf_p"}) {
    for (const auto& value : bad_values) {
      auto body = register_body();
      body[key] = value;
      const auto reply = do_register(body);
      EXPECT_EQ(reply.status, 400) << key << "=" << value.dump();
      EXPECT_EQ(reply.body.value("error", ""), "invalid_kdf_params") << key;
    }
  }
  // Khong request nao o tren duoc tao tai khoan.
  EXPECT_EQ(do_register(register_body()).status, 201);
}

TEST_F(AuthHttpTest, ExplicitDefaultKdfParamsAccepted) {
  auto body = register_body();
  body["kdf_m_kib"] = crypto::kArgon2Client.memory_kib;
  body["kdf_t"] = crypto::kArgon2Client.iterations;
  body["kdf_p"] = crypto::kArgon2Client.parallelism;
  EXPECT_EQ(do_register(body).status, 201);
}

TEST_F(AuthHttpTest, SaltMustBeExactly16Bytes) {
  for (const std::size_t size : {15u, 17u}) {
    auto body = register_body();
    body["salt"] = b64(size, 2);
    EXPECT_EQ(do_register(body).status, 400) << size;
  }
}

TEST_F(AuthHttpTest, AllZeroPublicKeyRejected) {
  auto body = register_body();
  body["public_key"] = b64(32, 0);
  EXPECT_EQ(do_register(body).status, 400);
}

}  // namespace