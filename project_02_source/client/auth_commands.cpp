// auth_commands.cpp - Cac lenh register, login, logout, whoami.
#include <ctime>
#include <iostream>
#include <memory>

#include "auth_flow.h"
#include "commands.h"
#include "crypto/crypto.h"
#include "env_util.h"
#include "prompt.h"

namespace client {
namespace {

constexpr const char* kDefaultServer = "http://127.0.0.1:8080";

struct ServerOpts {
  std::string username;
  std::string server;
};

std::string default_server() {
  const std::string env = env_get("LAB02_SERVER");
  return env.empty() ? std::string(kDefaultServer) : env;
}

std::string format_utc(std::int64_t t) {
  const std::time_t tt = static_cast<std::time_t>(t);
  std::tm tm_utc{};
#ifdef _WIN32
  gmtime_s(&tm_utc, &tt);
#else
  gmtime_r(&tt, &tm_utc);
#endif
  char buf[40];
  std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S UTC", &tm_utc);
  return buf;
}

void add_server_options(CLI::App* cmd, ServerOpts& o) {
  cmd->add_option("-u,--username", o.username, "Ten dang nhap")->required();
  cmd->add_option("-s,--server", o.server, "Dia chi server (mac dinh $LAB02_SERVER hoac " +
                                               std::string(kDefaultServer) + ")");
}

void do_register(const ServerOpts& o) {
  const ApiClient api(o.server.empty() ? default_server() : o.server);
  const SecretString pw = read_password("Mat khau: ");
  if (stdin_is_interactive() && env_get("LAB02_PASSWORD").empty()) {
    const SecretString again = read_password("Nhap lai mat khau: ");
    if (!crypto::constant_time_equal(crypto::ByteView(pw.view()), crypto::ByteView(again.view()))) {
      throw ClientError("Hai lan nhap mat khau khong khop.");
    }
  }
  (void)register_account(api, o.username, pw.view());
  std::cout << "Dang ky thanh cong. Hay dang nhap: client login --username " << o.username << "\n";
}

void do_login(const ServerOpts& o) {
  const ApiClient api(o.server.empty() ? default_server() : o.server);
  const SecretString pw = read_password("Mat khau: ");
  const Session s = login(api, o.username, pw.view());
  SessionStore(SessionStore::default_path()).save(s);

  std::cout << "Dang nhap thanh cong voi tai khoan " << s.username << ".\n";
  if (const auto exp = session_expiry(s)) {
    std::cout << "Phien het han luc " << format_utc(*exp) << ".\n";
  }
}

void do_logout() {
  const bool removed = SessionStore(SessionStore::default_path()).clear();
  std::cout << (removed ? "Da xoa phien dang nhap tren may nay.\n" : "Khong co phien dang nhap nao.\n");
  if (removed) {
    std::cout << "Luu y: token cu van hop le tren server cho den khi het han (server chua co thu hoi token).\n";
  }
}

void do_whoami() {
  const SessionStore store(SessionStore::default_path());
  const std::optional<Session> s = store.load();
  if (!s.has_value()) {
    std::cout << "Chua dang nhap.\n";
    return;
  }
  std::cout << "Tai khoan: " << s->username << "\n"
            << "user_id:   " << s->user_id << "\n"
            << "Server:    " << s->server_url << "\n";
  if (const auto exp = session_expiry(*s)) {
    std::cout << "Phien:     " << (is_session_expired(*s, now_unix()) ? "da het han luc " : "het han luc ")
              << format_utc(*exp) << "\n";
  }
}

}  // namespace

void register_auth_commands(CLI::App& app) {
  auto reg_opts = std::make_shared<ServerOpts>();
  auto* reg = app.add_subcommand("register", "Dang ky tai khoan moi");
  add_server_options(reg, *reg_opts);
  reg->callback([reg_opts] { do_register(*reg_opts); });

  auto login_opts = std::make_shared<ServerOpts>();
  auto* log_in = app.add_subcommand("login", "Dang nhap va luu phien");
  add_server_options(log_in, *login_opts);
  log_in->callback([login_opts] { do_login(*login_opts); });

  app.add_subcommand("logout", "Xoa phien dang nhap tren may nay")->callback([] { do_logout(); });
  app.add_subcommand("whoami", "Xem phien dang nhap hien tai")->callback([] { do_whoami(); });
}

}  // namespace client
