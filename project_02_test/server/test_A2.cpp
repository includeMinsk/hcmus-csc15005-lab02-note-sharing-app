#include <gtest/gtest.h>

#include <filesystem>
#include <string>

#include "auth.h"
#include "crypto/crypto.h"
#include "db.h"

namespace {

server_auth::AuthConfig test_config() {
  return {"test-pepper-secret-0123456789abcdef",
          "test-jwt-secret-0123456789abcdef0123456789", 3600};
}

}  // namespace

TEST(AuthTest, FakeSaltIsDeterministicAndDistinct) {
  const auto tmp_dir = std::filesystem::temp_directory_path() / "noteshare_a2_salt";
  std::error_code ec;
  std::filesystem::remove_all(tmp_dir, ec);

  {
    server_db::Database db;
    std::string err;
    ASSERT_TRUE(db.open((tmp_dir / "test.db").string(), (tmp_dir / "blobs").string(), err))
        << err;

    server_auth::AuthService auth(db, test_config());
    const std::string s1 = auth.make_fake_salt("nonexistent_alice");
    const std::string s2 = auth.make_fake_salt("nonexistent_alice");
    const std::string s3 = auth.make_fake_salt("nonexistent_bob");

    EXPECT_EQ(s1, s2);
    EXPECT_NE(s1, s3);
    EXPECT_EQ(crypto::base64url_decode(s1).size(), crypto::kSaltSize);
  }  // db dong ket noi SQLite tai day

  std::filesystem::remove_all(tmp_dir, ec);
  EXPECT_FALSE(ec) << ec.message();
}

TEST(AuthTest, JwtIssueVerifyAndMiddlewareModes) {
  const auto tmp_dir = std::filesystem::temp_directory_path() / "noteshare_a2_jwt";
  std::error_code ec;
  std::filesystem::remove_all(tmp_dir, ec);

  {
    server_db::Database db;
    std::string err;
    ASSERT_TRUE(db.open((tmp_dir / "test.db").string(), (tmp_dir / "blobs").string(), err))
        << err;

    const auto cfg = test_config();
    server_auth::AuthService auth(db, cfg);
    const std::string uid = crypto::base64url_encode(crypto::random_bytes(16));
    const std::string token = auth.issue_jwt(uid);

    std::string verr;
    auto verified = auth.verify_jwt(token, verr);
    ASSERT_TRUE(verified.has_value()) << verr;
    EXPECT_EQ(*verified, uid);

    // Che do tuy chon: khong co header -> ok = true, has_token = false
    httplib::Request req_no_auth;
    auto r_opt = auth.authenticate_request(req_no_auth, false);
    EXPECT_TRUE(r_opt.ok);
    EXPECT_FALSE(r_opt.has_token);

    // Che do bat buoc: khong co header -> ok = false
    auto r_req = auth.authenticate_request(req_no_auth, true);
    EXPECT_FALSE(r_req.ok);

    // Co token hop le -> ok = true, user_id dung
    httplib::Request req_ok;
    req_ok.set_header("Authorization", "Bearer " + token);
    auto r_ok = auth.authenticate_request(req_ok, true);
    EXPECT_TRUE(r_ok.ok);
    EXPECT_TRUE(r_ok.has_token);
    EXPECT_EQ(r_ok.user_id, uid);

    // Token bi sua -> sai ca o che do tuy chon lan bat buoc
    httplib::Request req_bad;
    req_bad.set_header("Authorization", "Bearer " + token + "x");
    EXPECT_FALSE(auth.authenticate_request(req_bad, false).ok);
    EXPECT_FALSE(auth.authenticate_request(req_bad, true).ok);

    // Token het han (ttl = 0)
    server_auth::AuthService expired_auth(db, {cfg.pepper, cfg.jwt_secret, 0});
    const std::string expired_token = expired_auth.issue_jwt(uid);
    EXPECT_FALSE(auth.verify_jwt(expired_token, verr).has_value());
  }  // db dong ket noi SQLite tai day

  std::filesystem::remove_all(tmp_dir, ec);
  EXPECT_FALSE(ec) << ec.message();
}