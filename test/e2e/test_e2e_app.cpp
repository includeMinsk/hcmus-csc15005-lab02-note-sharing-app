// T - Kiem thu dau-cuoi: chay tep thuc thi server va client that, moi nguoi dung mot
// thu muc phien rieng. Test chia theo 4 nhom cua de bai (Lab02.pdf muc 2.1).
// Chi doc/sua truc tiep CSDL va blob khi dong vai server bi chiem quyen.
#include <gtest/gtest.h>
#include <httplib.h>
#include <sqlite3.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <regex>
#include <string>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>

#include "auth.h"
#include "crypto/crypto.h"
#include "db.h"
#include "process.h"

namespace {

namespace fs = std::filesystem;
using json = nlohmann::json;
using Headers = httplib::Headers;

const std::string kPepper(32, 'p');
const std::string kJwtSecret(32, 'j');

std::string read_all(const fs::path& p) {
  std::ifstream in(p, std::ios::binary);
  return std::string(std::istreambuf_iterator<char>(in), {});
}

void write_all(const fs::path& p, const std::string& data) {
  std::ofstream out(p, std::ios::binary | std::ios::trunc);
  out.write(data.data(), static_cast<std::streamsize>(data.size()));
  ASSERT_TRUE(out) << p;
}

std::string random_data(std::size_t n) {
  const auto bytes = crypto::random_bytes(n);
  return std::string(bytes.begin(), bytes.end());
}

bool contains(const std::string& text, const std::string& part) {
  return text.find(part) != std::string::npos;
}

std::string strip_cr(std::string s) {
  s.erase(std::remove(s.begin(), s.end(), '\r'), s.end());
  return s;
}

struct CliResult {
  int code = -1;
  std::string out, err;
};

::testing::AssertionResult ok(const CliResult& r) {
  if (r.code == 0) return ::testing::AssertionSuccess();
  return ::testing::AssertionFailure() << "ma thoat " << r.code << "\n" << r.out << r.err;
}

struct Link {
  std::string url, share_id, key;
};

class AppTest : public ::testing::Test {
 protected:
  void SetUp() override {
    dir_ = fs::temp_directory_path() / ("noteshare_e2e_" + crypto::new_object_id());
    fs::create_directories(dir_);
    // Xin he dieu hanh mot cong trong roi tra lai cho server that dung.
    httplib::Server probe;
    port_ = probe.bind_to_any_port("127.0.0.1");
    ASSERT_GT(port_, 0);
    probe.stop();
  }

  void TearDown() override {
    if (HasFailure()) std::cerr << "--- log server ---\n" << read_all(dir_ / "server.log");
    server_.reset();
    std::error_code ec;
    fs::remove_all(dir_, ec);
  }

  // ---- Server ----

  e2e::Env server_env() const {
    return {{"SERVER_HOST", "127.0.0.1"},
            {"SERVER_PORT", std::to_string(port_)},
            {"SERVER_PEPPER", kPepper},
            {"JWT_SECRET", kJwtSecret},
            {"DB_PATH", (dir_ / "notes.db").u8string()},
            {"BLOB_DIR", (dir_ / "blobs").u8string()}};
  }

  std::unique_ptr<e2e::Process> spawn_server(const e2e::Env& extra) {
    e2e::Env env = server_env();
    for (const auto& [k, v] : extra) env[k] = v;
    return std::make_unique<e2e::Process>(fs::u8path(E2E_SERVER_EXE), std::vector<std::string>{},
                                          env, dir_, dir_ / "server.log", dir_ / "server.log");
  }

  void start_server(const e2e::Env& extra = {}) {
    server_ = spawn_server(extra);
    for (int i = 0; i < 200; ++i) {
      if (const auto res = http().Get("/health")) {
        ASSERT_EQ(res->status, 200) << res->body;
        return;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
    FAIL() << "server khong khoi dong duoc";
  }

  httplib::Client http() const { return httplib::Client("127.0.0.1", port_); }

  int get_status(const std::string& path, const Headers& headers = {}) const {
    const auto res = http().Get(path, headers);
    return res ? res->status : -1;
  }

  // ---- Client ----

  static std::string password_of(const std::string& user) { return "Mat-khau-cua-" + user + "-2026"; }

  CliResult cli_with_password(const std::string& user, const std::string& password,
                              const std::vector<std::string>& args) {
    const std::string tag = "cli" + std::to_string(++cli_count_);
    const fs::path out = dir_ / (tag + ".out"), err = dir_ / (tag + ".err");
    fs::create_directories(dir_ / user);
    e2e::Process p(fs::u8path(E2E_CLIENT_EXE), args,
                   {{"LAB02_HOME", (dir_ / user / "home").u8string()},
                    {"LAB02_SERVER", "http://127.0.0.1:" + std::to_string(port_)},
                    {"LAB02_PASSWORD", password}},
                   dir_ / user, out, err);
    CliResult r;
    r.code = p.wait(60000);
    r.out = strip_cr(read_all(out));
    r.err = strip_cr(read_all(err));
    return r;
  }

  CliResult cli(const std::string& user, const std::vector<std::string>& args) {
    return cli_with_password(user, password_of(user), args);
  }

  void sign_up(const std::string& user) {
    ASSERT_TRUE(ok(cli(user, {"register", "-u", user})));
    ASSERT_TRUE(ok(cli(user, {"login", "-u", user})));
  }

  static std::string match(const std::string& text, const std::string& pattern) {
    std::smatch m;
    if (std::regex_search(text, m, std::regex(pattern))) return m[1];
    ADD_FAILURE() << "khong thay '" << pattern << "' trong:\n" << text;
    return {};
  }

  std::string upload(const std::string& user, const fs::path& file) {
    const CliResult r = cli(user, {"upload", file.u8string()});
    EXPECT_TRUE(ok(r));
    return match(r.out, "ID: ([A-Za-z0-9_-]{22})");
  }

  std::string upload_text(const std::string& user, const std::string& name, const std::string& data) {
    const fs::path file = dir_ / fs::u8path(name);
    write_all(file, data);
    return upload(user, file);
  }

  Link share(const std::string& user, const std::string& note, std::vector<std::string> options = {}) {
    options.insert(options.begin(), {"share", note});
    const CliResult r = cli(user, options);
    EXPECT_TRUE(ok(r));
    Link link;
    link.url = match(r.out, "(http://\\S+)");
    link.share_id = match(link.url, "/s/([A-Za-z0-9_-]{22})#");
    link.key = match(link.url, "#([A-Za-z0-9_-]{43})$");
    return link;
  }

  std::string fingerprint_of(const std::string& user) {
    const CliResult r = cli(user, {"fingerprint"});
    EXPECT_TRUE(ok(r));
    return match(r.out, "\\n  ([0-9a-f ]{64,})\\n");
  }

  std::string send(const std::string& from, const std::string& note, const std::string& to) {
    const CliResult r = cli(from, {"send", note, "--to", to, "--fingerprint", fingerprint_of(to)});
    EXPECT_TRUE(ok(r));
    return match(r.out, "ID thu: ([A-Za-z0-9_-]{22})");
  }

  fs::path session_file(const std::string& user) const { return dir_ / user / "home" / "session.json"; }

  Headers bearer(const std::string& token) const { return {{"Authorization", "Bearer " + token}}; }
  Headers bearer_of(const std::string& user) const {
    return bearer(json::parse(read_all(session_file(user)))["token"].get<std::string>());
  }

  // ---- Nhin tu phia server (CSDL, blob) ----

  // Chay mot cau SQL bang ket noi rieng, tra ve cot dau cua moi dong.
  std::vector<std::string> sql(const std::string& query) const {
    std::vector<std::string> rows;
    sqlite3* db = nullptr;
    sqlite3_open((dir_ / "notes.db").u8string().c_str(), &db);
    sqlite3_busy_timeout(db, 5000);
    char* error = nullptr;
    sqlite3_exec(
        db, query.c_str(),
        [](void* out, int, char** values, char**) {
          static_cast<std::vector<std::string>*>(out)->push_back(values[0] ? values[0] : "");
          return 0;
        },
        &rows, &error);
    EXPECT_EQ(error, nullptr) << error << "\n" << query;
    sqlite3_free(error);
    sqlite3_close(db);
    return rows;
  }

  std::string sql_one(const std::string& query) const {
    const auto rows = sql(query);
    EXPECT_EQ(rows.size(), 1U) << query;
    return rows.empty() ? std::string{} : rows[0];
  }

  fs::path blob_of(const std::string& note) const {
    return fs::u8path(sql_one("SELECT blob_path FROM notes WHERE id='" + note + "'"));
  }

  fs::path dir_;
  int port_ = 0;
  int cli_count_ = 0;
  std::unique_ptr<e2e::Process> server_;
};

// Dat ten suite theo nhom de doc ket qua ctest la thay du 4 nhom.
class E2E1_Auth : public AppTest {};
class E2E2_Encryption : public AppTest {};
class E2E3_AccessLimit : public AppTest {};
class E2E4_EndToEnd : public AppTest {};

// ===================== Nhom 1: Xac thuc =====================

TEST_F(E2E1_Auth, RegisterLoginLogoutAndErrors) {
  start_server();
  EXPECT_NE(cli("alice", {"list"}).code, 0);  // chua dang nhap

  EXPECT_NE(cli_with_password("alice", "ngan", {"register", "-u", "alice"}).code, 0);
  ASSERT_TRUE(ok(cli("alice", {"register", "-u", "alice"})));
  const CliResult duplicate = cli("alice", {"register", "-u", "alice"});
  EXPECT_NE(duplicate.code, 0);
  EXPECT_TRUE(contains(duplicate.err, "da ton tai")) << duplicate.err;

  // Sai mat khau va tai khoan khong ton tai phai bao loi giong het nhau.
  const CliResult wrong = cli_with_password("alice", "sai-mat-khau", {"login", "-u", "alice"});
  const CliResult unknown = cli("alice", {"login", "-u", "khong-ton-tai"});
  EXPECT_NE(wrong.code, 0);
  EXPECT_NE(unknown.code, 0);
  EXPECT_EQ(wrong.err, unknown.err);
  EXPECT_FALSE(fs::exists(session_file("alice")));

  ASSERT_TRUE(ok(cli("alice", {"login", "-u", "alice"})));
  EXPECT_TRUE(contains(cli("alice", {"whoami"}).out, "Tai khoan: alice"));
  EXPECT_TRUE(ok(cli("alice", {"list"})));

  ASSERT_TRUE(ok(cli("alice", {"logout"})));
  EXPECT_FALSE(fs::exists(session_file("alice")));
  EXPECT_NE(cli("alice", {"list"}).code, 0);
}

TEST_F(E2E1_Auth, MissingForgedAndExpiredTokensAreRejected) {
  start_server();
  sign_up("alice");
  const std::string user_id = json::parse(read_all(session_file("alice")))["user_id"];

  // Tu ky token: dung khoa nhung chi song 1 giay, va con han nhung sai khoa.
  server_db::Database unused;
  const std::string expired =
      server_auth::AuthService(unused, {kPepper, kJwtSecret, 1}).issue_jwt(user_id);
  const std::string forged =
      server_auth::AuthService(unused, {kPepper, std::string(32, 'x'), 3600}).issue_jwt(user_id);
  // Doi chung: cung cach ky, dung khoa, con han thi phai duoc nhan.
  const std::string valid =
      server_auth::AuthService(unused, {kPepper, kJwtSecret, 3600}).issue_jwt(user_id);
  std::this_thread::sleep_for(std::chrono::milliseconds(2500));

  for (const char* path : {"/api/notes", "/api/e2e/inbox", "/api/users/alice/public-key"}) {
    EXPECT_EQ(get_status(path, bearer(valid)), 200) << path;
    EXPECT_EQ(get_status(path), 401) << path;
    EXPECT_EQ(get_status(path, bearer(forged)), 401) << path;
    EXPECT_EQ(get_status(path, bearer(expired)), 401) << path;
  }
}

TEST_F(E2E1_Auth, ServerRefusesWeakSecrets) {
  for (const char* name : {"SERVER_PEPPER", "JWT_SECRET"}) {
    EXPECT_NE(spawn_server({{name, "qua-ngan"}})->wait(10000), 0) << name;
  }
}

TEST_F(E2E1_Auth, AccountsAndNotesSurviveServerRestart) {
  start_server();
  sign_up("alice");
  const std::string note = upload_text("alice", "a.txt", "con nguyen sau khi khoi dong lai");
  server_.reset();
  start_server();
  ASSERT_TRUE(ok(cli("alice", {"login", "-u", "alice"})));
  ASSERT_TRUE(ok(cli("alice", {"download", note, "-o", "a.out"})));
  EXPECT_EQ(read_all(dir_ / "alice" / "a.out"), "con nguyen sau khi khoi dong lai");
}

// ===================== Nhom 2: Ma hoa / giai ma va bao ve khoa =====================

TEST_F(E2E2_Encryption, EveryFileTypeRoundTripsByteForByte) {
  start_server();
  sign_up("alice");
  const fs::path fixtures = fs::u8path(E2E_FIXTURES_DIR);
  write_all(dir_ / "rong.bin", "");
  write_all(dir_ / "mot-khoi.bin", random_data(64 * 1024));
  write_all(dir_ / "nhieu-khoi.bin", random_data(300 * 1024 + 7));
  write_all(dir_ / fs::u8path("ghi chú có dấu.txt"), "nội dung");

  for (const fs::path& file :
       {fixtures / "sample.txt", fixtures / "sample.pdf", fixtures / "sample.docx",
        dir_ / "rong.bin", dir_ / "mot-khoi.bin", dir_ / "nhieu-khoi.bin",
        dir_ / fs::u8path("ghi chú có dấu.txt")}) {
    SCOPED_TRACE(file.filename().u8string());
    ASSERT_TRUE(fs::exists(file));
    const std::string note = upload("alice", file);
    EXPECT_TRUE(contains(cli("alice", {"list"}).out, file.filename().u8string()));
    // Khong co -o: luu trong thu muc hien tai voi ten goc da giai ma.
    ASSERT_TRUE(ok(cli("alice", {"download", note})));
    EXPECT_TRUE(read_all(dir_ / "alice" / file.filename()) == read_all(file));
  }
}

TEST_F(E2E2_Encryption, FiftyMebibyteLimit) {
  start_server();
  sign_up("alice");
  const std::size_t limit = 50U * 1024U * 1024U;
  const std::string data = random_data(1024 * 1024);
  std::string big;
  big.reserve(limit + 1);
  while (big.size() < limit) big += data;

  const std::string note = upload_text("alice", "50MiB.bin", big);
  ASSERT_TRUE(ok(cli("alice", {"download", note, "-o", "big.out"})));
  EXPECT_TRUE(read_all(dir_ / "alice" / "big.out") == big);

  write_all(dir_ / "qua-lon.bin", big + "x");
  EXPECT_NE(cli("alice", {"upload", (dir_ / "qua-lon.bin").u8string()}).code, 0);
  EXPECT_EQ(sql_one("SELECT COUNT(*) FROM notes"), "1");
}

TEST_F(E2E2_Encryption, ServerStorageHoldsNoSecrets) {
  start_server();
  sign_up("alice");
  sign_up("bob");
  const std::string text = "NOI-DUNG-BI-MAT-0123456789-KHONG-DUOC-LO";
  const std::string note = upload_text("alice", "ten-tep-bi-mat.txt", text);
  const std::string other = upload_text("alice", "tep-khac.txt", text);
  const Link link = share("alice", note);
  const Link other_link = share("alice", other);
  EXPECT_NE(link.key, other_link.key);  // moi ghi chu mot khoa rieng
  ASSERT_TRUE(ok(cli("bob", {"open", link.url, "-o", "b.txt"})));
  ASSERT_TRUE(ok(cli("bob", {"receive", send("alice", note, "bob"), "-o", "c.txt"})));
  server_.reset();

  const auto raw_key = crypto::base64url_decode(link.key);
  const std::vector<std::string> secrets = {password_of("alice"),
                                            password_of("bob"),
                                            text,
                                            "ten-tep-bi-mat",
                                            link.key,
                                            std::string(raw_key.begin(), raw_key.end())};
  // CSDL (ca tep -wal), blob va log cua server.
  std::vector<fs::path> files = {dir_ / "server.log"};
  for (const auto& e : fs::directory_iterator(dir_)) {
    if (e.path().filename().u8string().rfind("notes.db", 0) == 0) files.push_back(e.path());
  }
  for (const auto& e : fs::directory_iterator(dir_ / "blobs")) files.push_back(e.path());
  ASSERT_GE(files.size(), 4U);  // log, CSDL, hai blob

  std::string stored;
  for (const auto& file : files) stored += read_all(file);
  EXPECT_TRUE(contains(stored, note));  // doi chung: da doc dung noi server luu
  for (std::size_t i = 0; i < secrets.size(); ++i) {
    EXPECT_FALSE(contains(stored, secrets[i])) << "lo bi mat so " << i;
  }

  // Tep phien tren may client cung khong co mat khau hay khoa ghi chu.
  const std::string session = read_all(session_file("alice"));
  EXPECT_FALSE(contains(session, password_of("alice")));
  EXPECT_FALSE(contains(session, link.key));
}

TEST_F(E2E2_Encryption, TamperedTruncatedOrSwappedBlobsAreRejected) {
  start_server();
  sign_up("alice");
  const std::string first = upload_text("alice", "1.bin", random_data(200 * 1024));
  const std::string second = upload_text("alice", "2.bin", random_data(200 * 1024));
  const std::string good = read_all(blob_of(first));
  const fs::path out = dir_ / "alice" / "out.bin";
  const std::size_t header = 17, chunk = 64 * 1024 + 16;

  std::string flipped = good;
  flipped[good.size() / 2] = static_cast<char>(flipped[good.size() / 2] ^ 1);
  std::string reordered = good.substr(0, header) + good.substr(header + chunk, chunk) +
                          good.substr(header, chunk) + good.substr(header + 2 * chunk);
  ASSERT_EQ(reordered.size(), good.size());

  for (const std::string& bad :
       {flipped, reordered, good.substr(0, header + 2 * chunk), read_all(blob_of(second))}) {
    // Server gian sua ca kich thuoc trong CSDL cho khop.
    write_all(blob_of(first), bad);
    sql("UPDATE notes SET size_bytes=" + std::to_string(bad.size()) + " WHERE id='" + first + "'");
    const CliResult r = cli("alice", {"download", first, "-o", "out.bin"});
    EXPECT_NE(r.code, 0);
    EXPECT_TRUE(contains(r.err, "mat ma")) << r.err;
    EXPECT_FALSE(fs::exists(out));
  }

  write_all(blob_of(first), good);
  sql("UPDATE notes SET size_bytes=" + std::to_string(good.size()) + " WHERE id='" + first + "'");
  EXPECT_TRUE(ok(cli("alice", {"download", first, "-o", "out.bin"})));
}

TEST_F(E2E2_Encryption, OtherUsersCannotTouchANote) {
  start_server();
  sign_up("alice");
  sign_up("bob");
  const std::string note = upload_text("alice", "a.txt", "cua alice");
  EXPECT_NE(cli("bob", {"download", note}).code, 0);
  EXPECT_NE(cli("bob", {"share", note}).code, 0);
  EXPECT_NE(cli("bob", {"delete", note}).code, 0);
  EXPECT_FALSE(contains(cli("bob", {"list"}).out, note));

  const fs::path blob = blob_of(note);
  ASSERT_TRUE(ok(cli("alice", {"delete", note})));
  EXPECT_FALSE(fs::exists(blob));
  EXPECT_NE(cli("alice", {"download", note}).code, 0);
}

// ===================== Nhom 3: Gioi han truy cap =====================

TEST_F(E2E3_AccessLimit, LinkOpensWithoutLoginUntilViewsRunOut) {
  start_server();
  sign_up("alice");
  const std::string note = upload_text("alice", "a.txt", "chia se");
  const Link link = share("alice", note, {"--max-views", "2"});

  // "khach" chua tung dang ky.
  ASSERT_TRUE(ok(cli("khach", {"open", link.url})));
  EXPECT_EQ(read_all(dir_ / "khach" / "a.txt"), "chia se");
  ASSERT_TRUE(ok(cli("khach", {"open", link.url, "-o", "2.txt"})));
  EXPECT_NE(cli("khach", {"open", link.url, "-o", "3.txt"}).code, 0);
  EXPECT_FALSE(fs::exists(dir_ / "khach" / "3.txt"));
  EXPECT_EQ(get_status("/s/" + link.share_id), 410);
}

TEST_F(E2E3_AccessLimit, WrongKeyInLinkCannotDecrypt) {
  start_server();
  sign_up("alice");
  const Link a = share("alice", upload_text("alice", "a.txt", "A"));
  const Link b = share("alice", upload_text("alice", "b.txt", "B"));
  const std::string mixed = a.url.substr(0, a.url.find('#') + 1) + b.key;
  EXPECT_NE(cli("khach", {"open", mixed, "-o", "x.txt"}).code, 0);
  EXPECT_FALSE(fs::exists(dir_ / "khach" / "x.txt"));
}

TEST_F(E2E3_AccessLimit, ConcurrentRequestsNeverExceedMaxViews) {
  start_server();
  sign_up("alice");
  const Link link = share("alice", upload_text("alice", "a.txt", "dua nhau"), {"--max-views", "3"});

  std::atomic<int> success{0}, gone{0};
  std::atomic<bool> go{false};
  std::vector<std::thread> threads;
  for (int i = 0; i < 20; ++i) {
    threads.emplace_back([&] {
      while (!go) std::this_thread::yield();
      const int status = get_status("/s/" + link.share_id);
      if (status == 200) ++success;
      if (status == 410) ++gone;
    });
  }
  go = true;
  for (auto& t : threads) t.join();
  EXPECT_EQ(success, 3);
  EXPECT_EQ(gone, 17);
  EXPECT_EQ(sql_one("SELECT used_views FROM shares"), "3");
}

TEST_F(E2E3_AccessLimit, ExpiredLinkIsBlockedThenRemoved) {
  start_server({{"CLEANUP_INTERVAL_SEC", "1"}, {"CLEANUP_GRACE_SEC", "4"}});
  sign_up("alice");
  const std::string note = upload_text("alice", "a.txt", "het han");
  const Link lasting = share("alice", note);
  const Link link = share("alice", note, {"--expires", "3"});
  EXPECT_EQ(get_status("/s/" + link.share_id), 200);

  // Cho link doi khoi trang thai cu, tra ve trang thai moi.
  const auto next_status = [&](int old) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
    int status = old;
    while (status == old && std::chrono::steady_clock::now() < deadline) {
      std::this_thread::sleep_for(std::chrono::milliseconds(50));
      status = get_status("/s/" + link.share_id);
    }
    return status;
  };
  ASSERT_EQ(next_status(200), 410);
  EXPECT_NE(cli("khach", {"open", link.url, "-o", "x.txt"}).code, 0);
  EXPECT_FALSE(fs::exists(dir_ / "khach" / "x.txt"));

  // C3b: luong nen xoa han dong share, con link chua het han va ghi chu con nguyen.
  ASSERT_EQ(next_status(410), 404);
  EXPECT_EQ(sql_one("SELECT id FROM shares"), lasting.share_id);
  EXPECT_TRUE(ok(cli("alice", {"download", note, "-o", "a.out"})));
}

TEST_F(E2E3_AccessLimit, OnlyOwnerCanRevoke) {
  start_server();
  sign_up("alice");
  sign_up("bob");
  const Link link = share("alice", upload_text("alice", "a.txt", "huy"));
  EXPECT_NE(cli("bob", {"revoke", link.share_id}).code, 0);
  EXPECT_EQ(get_status("/s/" + link.share_id), 200);
  ASSERT_TRUE(ok(cli("alice", {"revoke", link.share_id})));
  EXPECT_EQ(get_status("/s/" + link.share_id), 404);
  EXPECT_NE(cli("khach", {"open", link.url}).code, 0);
}

TEST_F(E2E3_AccessLimit, RequireAuthLinkNeedsLogin) {
  start_server();
  sign_up("alice");
  sign_up("bob");
  const Link link = share("alice", upload_text("alice", "a.txt", "can dang nhap"),
                          {"--require-auth", "--max-views", "1"});
  EXPECT_NE(cli("khach", {"open", link.url}).code, 0);
  EXPECT_EQ(get_status("/s/" + link.share_id), 401);
  EXPECT_EQ(get_status("/s/" + link.share_id, bearer("token-gia")), 401);
  // Cac lan bi chan khong duoc lam mat luot duy nhat.
  ASSERT_TRUE(ok(cli("bob", {"open", link.url})));
  EXPECT_EQ(read_all(dir_ / "bob" / "a.txt"), "can dang nhap");
}

// ===================== Nhom 4: Ma hoa dau-cuoi =====================

TEST_F(E2E4_EndToEnd, OnlyRecipientCanReadAMessage) {
  start_server();
  for (const char* user : {"alice", "bob", "carol"}) sign_up(user);
  const std::string data = random_data(150 * 1024);
  const std::string note = upload_text("alice", "gui-bob.bin", data);
  const std::string msg = send("alice", note, "bob");

  const CliResult inbox = cli("bob", {"inbox"});
  EXPECT_TRUE(contains(inbox.out, msg) && contains(inbox.out, "tu alice") &&
              contains(inbox.out, "gui-bob.bin"))
      << inbox.out;
  ASSERT_TRUE(ok(cli("bob", {"receive", msg})));
  EXPECT_TRUE(read_all(dir_ / "bob" / "gui-bob.bin") == data);

  EXPECT_FALSE(contains(cli("carol", {"inbox"}).out, msg));
  EXPECT_NE(cli("carol", {"receive", msg}).code, 0);
  EXPECT_EQ(get_status("/api/e2e/inbox/" + msg + "/blob", bearer_of("carol")), 404);
  EXPECT_EQ(get_status("/api/e2e/inbox/" + msg + "/blob", bearer_of("bob")), 200);

  // Server gian chuyen thu sang hop thu cua Carol: tai duoc blob nhung khong mo duoc khoa.
  sql("UPDATE e2e_msgs SET recipient_id=(SELECT id FROM users WHERE username='carol')");
  EXPECT_TRUE(contains(cli("carol", {"inbox", "--ids-only"}).out, msg));
  EXPECT_NE(cli("carol", {"receive", msg, "-o", "x.bin"}).code, 0);
  EXPECT_FALSE(fs::exists(dir_ / "carol" / "x.bin"));
}

TEST_F(E2E4_EndToEnd, EverySendUsesAFreshSessionKey) {
  start_server();
  sign_up("alice");
  sign_up("bob");
  const std::string note = upload_text("alice", "a.txt", "gui hai lan");
  const std::string first = send("alice", note, "bob");
  const std::string second = send("alice", note, "bob");
  EXPECT_EQ(sql_one("SELECT COUNT(DISTINCT eph_pk) FROM e2e_msgs"), "2");
  EXPECT_EQ(sql_one("SELECT COUNT(DISTINCT wrapped_nk) FROM e2e_msgs"), "2");
  EXPECT_TRUE(ok(cli("bob", {"receive", first, "-o", "1.txt"})));
  EXPECT_TRUE(ok(cli("bob", {"receive", second, "-o", "2.txt"})));

  // Hoan doi khoa tam giua hai goi: khoa phien tinh ra sai nen ca hai deu khong mo duoc.
  sql("UPDATE e2e_msgs SET eph_pk=(SELECT o.eph_pk FROM e2e_msgs o WHERE o.id<>e2e_msgs.id) "
      "WHERE id='" + first + "'");
  EXPECT_NE(cli("bob", {"receive", first, "-o", "3.txt"}).code, 0);
}

TEST_F(E2E4_EndToEnd, SwappedPublicKeyIsDetected) {
  start_server();
  sign_up("alice");
  sign_up("bob");
  sign_up("mallory");
  const std::string note = upload_text("alice", "a.txt", "chi cho bob");

  // Lan dau, khong co ai xac nhan fingerprint thi khong gui.
  EXPECT_NE(cli("alice", {"send", note, "--to", "bob"}).code, 0);
  const std::string real = fingerprint_of("bob");
  ASSERT_TRUE(ok(cli("alice", {"send", note, "--to", "bob", "--fingerprint", real})));
  ASSERT_TRUE(ok(cli("alice", {"send", note, "--to", "bob"})));  // da ghi nho

  sql("UPDATE users SET public_key=(SELECT public_key FROM users WHERE username='mallory') "
      "WHERE username='bob'");
  const CliResult r = cli("alice", {"send", note, "--to", "bob"});
  EXPECT_NE(r.code, 0);
  EXPECT_TRUE(contains(r.err, "CANH BAO")) << r.err;
  EXPECT_NE(cli("alice", {"send", note, "--to", "bob", "--fingerprint", real}).code, 0);
  EXPECT_EQ(sql_one("SELECT COUNT(*) FROM e2e_msgs"), "2");
  // Bob tu kiem tra cung thay server dang phat sai khoa.
  EXPECT_NE(cli("bob", {"fingerprint"}).code, 0);
}

TEST_F(E2E4_EndToEnd, DeletingNoteRemovesMessagesAndLinks) {
  start_server();
  sign_up("alice");
  sign_up("bob");
  const std::string note = upload_text("alice", "a.txt", "se bi xoa");
  const std::string msg = send("alice", note, "bob");
  const Link link = share("alice", note);
  ASSERT_TRUE(ok(cli("alice", {"delete", note})));
  EXPECT_NE(cli("bob", {"receive", msg}).code, 0);
  EXPECT_EQ(get_status("/s/" + link.share_id), 404);
  EXPECT_EQ(sql_one("SELECT COUNT(*) FROM e2e_msgs"), "0");
  EXPECT_EQ(sql_one("SELECT COUNT(*) FROM shares"), "0");
}

}  // namespace
