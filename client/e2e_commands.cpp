// e2e_commands.cpp - Lenh fingerprint, send, inbox, receive (D2).
#include <ctime>
#include <iostream>
#include <memory>

#include "auth_flow.h"
#include "commands.h"
#include "crypto/crypto.h"
#include "e2e_client.h"
#include "notes_client.h"
#include "prompt.h"

namespace client {
namespace {

Session current_session() { return require_session(SessionStore(SessionStore::default_path())); }

crypto::UnlockedAccount unlock(const Session& s) {
  const SecretString pw = read_password("Mat khau: ");
  return unlock_session_keys(s, pw.view());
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

bool ask_fingerprint(const RecipientKey& key) {
  std::cerr << "Lan dau gui cho " << key.username << ". Fingerprint server tra ve:\n  "
            << key.fingerprint << "\n"
            << "Hay hoi " << key.username
            << " qua kenh khac (goi dien, gap mat): lenh 'client fingerprint' tren may ho phai ra "
               "dung chuoi nay.\nDa doi chieu va khop? [y/N] "
            << std::flush;
  std::string answer;
  std::getline(std::cin, answer);
  while (!answer.empty() && (answer.back() == '\r' || answer.back() == ' ')) answer.pop_back();
  return answer == "y" || answer == "Y";
}

// Khoa cua minh: tinh tu khoa rieng (khong tin server), roi doi chieu voi khoa server dang phat.
void show_own_fingerprint() {
  const Session s = current_session();
  const crypto::UnlockedAccount account = unlock(s);
  std::cout << "Fingerprint cua ban (" << s.username << "):\n  "
            << crypto::fingerprint(account.public_key) << "\n";
  const RecipientKey published = fetch_public_key(make_api_client(s), s.username);
  if (published.public_key != account.public_key) {
    throw ClientError(
        "CANH BAO: server dang phat khoa cong khai KHAC khoa cua ban. Nguoi khac gui cho ban co the "
        "bi doc trom.\n  Server phat: " + published.fingerprint);
  }
  std::cout << "Khoa server dang phat cho nguoi khac: khop.\n";
}

void show_user_fingerprint(const std::string& username) {
  const Session s = current_session();
  const RecipientKey key = fetch_public_key(make_api_client(s), username);
  std::cout << "Fingerprint cua " << username << " (do server tra ve):\n  " << key.fingerprint << "\n";
  const auto saved = KnownKeys(KnownKeys::default_path()).find(s.server_url, username);
  if (!saved) {
    std::cout << "Chua xac nhan. Hay doi chieu voi " << username << " qua kenh khac.\n";
  } else if (crypto::verify_fingerprint(key.public_key, *saved)) {
    std::cout << "Khop voi fingerprint ban da xac nhan.\n";
  } else {
    throw ClientError("CANH BAO: KHAC voi fingerprint ban da xac nhan truoc day:\n  " + *saved);
  }
}

struct SendOpts {
  std::string note_id, to, fingerprint;
};

void do_send(const SendOpts& o) {
  if (!crypto::is_valid_object_id(o.note_id)) throw ClientError("ID ghi chu khong hop le.");
  const Session s = current_session();
  const ApiClient api = make_api_client(s);
  const RecipientKey recipient = fetch_public_key(api, o.to);
  require_trusted_key(recipient, s.server_url, KnownKeys(KnownKeys::default_path()), o.fingerprint,
                      stdin_is_interactive() ? ConfirmFingerprint(ask_fingerprint) : nullptr);
  const crypto::UnlockedAccount account = unlock(s);
  const std::string id = send_note(api, account.uk, o.note_id, recipient);
  std::cout << "Da gui cho " << recipient.username << ". ID thu: " << id << "\n";
}

void do_inbox(bool ids_only) {
  const Session s = current_session();
  const auto messages = list_inbox(make_api_client(s));
  if (messages.empty()) {
    std::cout << "Hop thu trong.\n";
    return;
  }
  crypto::UnlockedAccount account;
  if (!ids_only) account = unlock(s);
  for (const auto& m : messages) {
    std::cout << m.id << "  " << format_utc(m.created_at) << "  tu " << m.sender << "  "
              << m.size_bytes << " byte (da ma hoa)";
    if (!ids_only) {
      try {
        const std::string name = message_name(account.private_key, m);
        std::cout << "  " << (is_safe_file_name(name) ? name : "(ten khong an toan)");
      } catch (const crypto::Error&) {
        std::cout << "  (khong giai ma duoc ten)";
      }
    }
    std::cout << "\n";
  }
  std::cout << "Luu y: ten nguoi gui do server khai, khong duoc xac thuc bang mat ma.\n";
}

struct ReceiveOpts {
  std::string id, out;
  bool force = false;
};

void do_receive(const ReceiveOpts& o) {
  const Session s = current_session();
  const crypto::UnlockedAccount account = unlock(s);
  const auto path = receive_note(make_api_client(s), account.private_key, o.id,
                                 std::filesystem::u8path(o.out), o.force);
  std::cout << "Da luu: " << path.u8string() << "\n";
}

}  // namespace

void register_e2e_commands(CLI::App& app) {
  auto user = std::make_shared<std::string>();
  auto* fp = app.add_subcommand("fingerprint", "Xem fingerprint khoa cong khai cua minh hoac nguoi khac");
  fp->add_option("username", *user, "Nguoi can xem (bo trong: cua chinh minh)");
  fp->callback([user] { user->empty() ? show_own_fingerprint() : show_user_fingerprint(*user); });

  auto send_opts = std::make_shared<SendOpts>();
  auto* send = app.add_subcommand("send", "Gui ghi chu dau-cuoi cho nguoi dung khac");
  send->add_option("id", send_opts->note_id, "ID ghi chu (xem lenh list)")->required();
  send->add_option("-t,--to", send_opts->to, "Ten nguoi nhan")->required();
  send->add_option("--fingerprint", send_opts->fingerprint,
                   "Fingerprint nguoi nhan da cho ban qua kenh khac (khong hoi lai)");
  send->callback([send_opts] { do_send(*send_opts); });

  auto ids_only = std::make_shared<bool>(false);
  auto* inbox = app.add_subcommand("inbox", "Xem cac ghi chu nguoi khac gui cho minh");
  inbox->add_flag("--ids-only", *ids_only, "Khong hoi mat khau, khong giai ma ten tep");
  inbox->callback([ids_only] { do_inbox(*ids_only); });

  auto recv_opts = std::make_shared<ReceiveOpts>();
  auto* receive = app.add_subcommand("receive", "Tai mot ghi chu trong hop thu ve roi giai ma");
  receive->add_option("id", recv_opts->id, "ID thu (xem lenh inbox)")->required();
  receive->add_option("-o,--output", recv_opts->out, "Tep dich (mac dinh: ten goc)");
  receive->add_flag("--force", recv_opts->force, "Ghi de tep da co");
  receive->callback([recv_opts] { do_receive(*recv_opts); });
}

}  // namespace client
