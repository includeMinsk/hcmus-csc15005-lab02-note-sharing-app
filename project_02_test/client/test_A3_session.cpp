#include <gtest/gtest.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>

#include "api_client.h"
#include "auth_flow.h"
#include "crypto/crypto.h"
#include "jwt_util.h"
#include "prompt.h"
#include "session_store.h"

namespace fs = std::filesystem;
using namespace client;

namespace {

  fs::path fresh_dir(const std::string& tag) {
    const fs::path d = fs::temp_directory_path() / ("noteshare_a3_" + tag + "_" + crypto::new_object_id());
    fs::remove_all(d);
    return d;
  }

  Session sample_session() {
    Session s;
    s.server_url = "http://127.0.0.1:8080";
    s.username = "alice";
    s.user_id = crypto::new_object_id();
    s.token = "h.p.s";
    s.salt = crypto::base64url_encode(crypto::random_bytes(16));
    s.kdf_m_kib = 65536;
    s.kdf_t = 3;
    s.kdf_p = 1;
    s.wrapped_uk = crypto::base64url_encode(crypto::random_bytes(60));
    s.wrapped_private_key = crypto::base64url_encode(crypto::random_bytes(60));
    return s;
  }

  // Tao JWT gia chi de thu doc exp (khong co chu ky that).
  std::string fake_jwt(const std::string& payload_json) {
    return "e30." + crypto::base64url_encode(crypto::ByteView(std::string_view(payload_json))) + ".sig";
  }

  void set_env(const char* name, const char* value) {
#ifdef _WIN32
    _putenv_s(name, value);
#else
    setenv(name, value, 1);
#endif
  }

  void unset_env(const char* name) {
#ifdef _WIN32
    _putenv_s(name, "");
#else
    unsetenv(name);
#endif
  }

}  // namespace

TEST(SessionStore, SaveLoadRoundTripAndOverwrite) {
  const fs::path dir = fresh_dir("rt");
  const SessionStore store(dir / "sub" / "session.json");
  EXPECT_FALSE(store.load().has_value());  // chua co tep

  Session s = sample_session();
  store.save(s);
  auto loaded = store.load();
  ASSERT_TRUE(loaded.has_value());
  EXPECT_EQ(loaded->username, s.username);
  EXPECT_EQ(loaded->user_id, s.user_id);
  EXPECT_EQ(loaded->token, s.token);
  EXPECT_EQ(loaded->salt, s.salt);
  EXPECT_EQ(loaded->kdf_m_kib, 65536u);
  EXPECT_EQ(loaded->wrapped_uk, s.wrapped_uk);
  EXPECT_EQ(loaded->wrapped_private_key, s.wrapped_private_key);

  s.token = "x.y.z";
  store.save(s);  // ghi de
  EXPECT_EQ(store.load()->token, "x.y.z");
  EXPECT_FALSE(fs::exists(fs::path(store.path().string() + ".tmp")));  // khong de lai tep tam

  EXPECT_TRUE(store.clear());
  EXPECT_FALSE(store.clear());
  EXPECT_FALSE(store.load().has_value());
  fs::remove_all(dir);
}

#ifndef _WIN32
TEST(SessionStore, FileIsOwnerOnly) {
  const fs::path dir = fresh_dir("perm");
  const SessionStore store(dir / "session.json");
  store.save(sample_session());
  const auto perms = fs::status(store.path()).permissions();
  EXPECT_EQ(perms & (fs::perms::group_all | fs::perms::others_all), fs::perms::none);
  EXPECT_NE(perms & fs::perms::owner_read, fs::perms::none);
  fs::remove_all(dir);
}
#endif

TEST(SessionStore, CorruptFileIsReportedNotIgnored) {
  const fs::path dir = fresh_dir("bad");
  fs::create_directories(dir);
  const SessionStore store(dir / "session.json");
  { std::ofstream(store.path()) << "not json"; }
  EXPECT_THROW(store.load(), ClientError);
  { std::ofstream(store.path()) << R"({"server":"http://x","username":"a"})"; }  // thieu truong
  EXPECT_THROW(store.load(), ClientError);
  fs::remove_all(dir);
}

TEST(SessionStore, DefaultPathHonoursLab02Home) {
  set_env("LAB02_HOME", "/tmp/some_lab02_home");
  EXPECT_EQ(SessionStore::default_path(), fs::path("/tmp/some_lab02_home") / "session.json");
  unset_env("LAB02_HOME");
}

TEST(SessionStore, SessionFileHoldsNoPlaintextKeysOrPassword) {
  // Tep phien chi duoc chua cac truong da khai bao; khong co truong nao cho UK/khoa rieng/mat khau.
  const fs::path dir = fresh_dir("fields");
  const SessionStore store(dir / "session.json");
  store.save(sample_session());
  std::ifstream in(store.path());
  const auto j = nlohmann::json::parse(in);
  for (const auto& [key, value] : j.items()) {
    EXPECT_TRUE(key == "version" || key == "server" || key == "username" || key == "user_id" ||
      key == "token" || key == "salt" || key == "kdf_m_kib" || key == "kdf_t" ||
      key == "kdf_p" || key == "wrapped_uk" || key == "wrapped_private_key")
      << "truong la trong tep phien: " << key;
  }
  in.close();
  fs::remove_all(dir);
}

TEST(JwtExpiry, ParsesExpAndRejectsGarbage) {
  EXPECT_EQ(jwt_expiry(fake_jwt(R"({"sub":"u","exp":1893456000})")), 1893456000);
  EXPECT_FALSE(jwt_expiry(fake_jwt(R"({"sub":"u"})")).has_value());
  EXPECT_FALSE(jwt_expiry(fake_jwt(R"({"exp":"soon"})")).has_value());
  EXPECT_FALSE(jwt_expiry("not-a-jwt").has_value());
  EXPECT_FALSE(jwt_expiry("a.%%%.c").has_value());
  EXPECT_FALSE(jwt_expiry("").has_value());
}

TEST(Session, ExpiryAndRequireSession) {
  const fs::path dir = fresh_dir("req");
  const SessionStore store(dir / "session.json");
  EXPECT_THROW(require_session(store), ClientError);  // chua dang nhap

  Session s = sample_session();
  s.token = fake_jwt(R"({"exp":100})");
  EXPECT_TRUE(is_session_expired(s, 100));
  EXPECT_FALSE(is_session_expired(s, 99));
  store.save(s);
  EXPECT_THROW(require_session(store), ClientError);  // het han

  s.token = fake_jwt("{\"exp\":" + std::to_string(now_unix() + 3600) + "}");
  store.save(s);
  EXPECT_EQ(require_session(store).username, "alice");

  s.token = "opaque-token";  // khong doc duoc exp -> khong coi la het han, de server quyet dinh
  EXPECT_FALSE(is_session_expired(s, now_unix()));
  fs::remove_all(dir);
}

TEST(Validation, UsernameRulesMatchServer) {
  EXPECT_TRUE(is_valid_username("abc"));
  EXPECT_TRUE(is_valid_username("Alice_1.x-y"));
  EXPECT_FALSE(is_valid_username("ab"));
  EXPECT_FALSE(is_valid_username(std::string(65, 'a')));
  EXPECT_FALSE(is_valid_username("bad name"));
  EXPECT_FALSE(is_valid_username("a/b"));
  EXPECT_FALSE(is_valid_username("t\xC3\xA9n"));
}

TEST(Prompt, ReadsPasswordFromEnvironmentForScripts) {
  set_env("LAB02_PASSWORD", "env-secret-123");
  const SecretString pw = read_password("x: ");
  EXPECT_EQ(pw.view(), "env-secret-123");
  unset_env("LAB02_PASSWORD");
}

TEST(Prompt, SecretStringWipesAndMoves) {
  SecretString a(std::string("topsecret"));
  SecretString b = std::move(a);
  EXPECT_TRUE(a.empty());  // NOLINT: kiem tra trang thai sau move
  EXPECT_EQ(b.view(), "topsecret");
  b.wipe();
  EXPECT_TRUE(b.empty());
}

TEST(ApiClient, RejectsNonHttpAndReportsNetworkErrors) {
  try {
    ApiClient bad("https://example.com");
    FAIL() << "phai tu choi https";
  }
  catch (const ApiError& e) {
    EXPECT_EQ(e.code(), "unsupported_scheme");
  }
  EXPECT_THROW(ApiClient("example.com"), ApiError);

  const ApiClient api("http://127.0.0.1:1");  // cong dong, ket noi bi tu choi
  try {
    api.get_json("/api/auth/salt?username=abc");
    FAIL() << "phai loi mang";
  }
  catch (const ApiError& e) {
    EXPECT_EQ(e.http_status(), 0);
    EXPECT_EQ(e.code(), "network_error");
  }
}
