// note_commands.cpp - Lenh list, delete (C1), upload, download (B3), share, open (C2),
// revoke, --require-auth (C3a).
#include <ctime>
#include <iostream>
#include <memory>
#include <optional>

#include "auth_flow.h"
#include "commands.h"
#include "crypto/crypto.h"
#include "notes_client.h"
#include "prompt.h"

namespace client
{
    namespace
    {

        Session current_session()
        {
            return require_session(SessionStore(SessionStore::default_path()));
        }

        ApiClient session_api() { return make_api_client(current_session()); }

        // Hoi mat khau va mo UK trong RAM, truoc khi gui bat cu thu gi len server.
        crypto::UnlockedAccount unlock(const Session &s)
        {
            const SecretString pw = read_password("Mat khau: ");
            return unlock_session_keys(s, pw.view());
        }

        std::string format_utc(std::int64_t t)
        {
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

    } // namespace

    void register_note_commands(CLI::App &app)
    {
        auto ids_only = std::make_shared<bool>(false);
        auto *list = app.add_subcommand("list", "Liet ke ghi chu");
        list->add_flag("--ids-only", *ids_only, "Khong hoi mat khau, khong giai ma ten tep");
        list->callback([ids_only]
                       {
    const Session s = current_session();
    const auto notes = list_notes(make_api_client(s));
    if (notes.empty()) {
      std::cout << "Chua co ghi chu.\n";
      return;
    }
    crypto::UnlockedAccount account;
    if (!*ids_only) account = unlock(s);
    for (const auto& n : notes) {
      std::cout << n.id << "  " << format_utc(n.created_at) << "  " << n.size_bytes
                << " byte (da ma hoa)";
      if (!*ids_only) {
        try {
          const std::string name = note_name(account.uk, n);
          std::cout << "  " << (is_safe_file_name(name) ? name : "(ten khong an toan)");
        } catch (const crypto::Error&) {
          std::cout << "  (khong giai ma duoc ten)";
        }
      }
      std::cout << "\n";
    } });

        auto file = std::make_shared<std::string>();
        auto *up = app.add_subcommand("upload", "Ma hoa roi tai tep len");
        up->add_option("file", *file, "Duong dan tep")->required();
        up->callback([file]
                     {
    const Session s = current_session();
    const auto account = unlock(s);
    const std::string id =
        upload_file(make_api_client(s), account.uk, std::filesystem::u8path(*file));
    std::cout << "Da tai len. ID: " << id << "\n"; });

        struct DownloadOpts
        {
            std::string id, out;
            bool force = false;
        };
        auto opts = std::make_shared<DownloadOpts>();
        auto *down = app.add_subcommand("download", "Tai ghi chu ve roi giai ma");
        down->add_option("id", opts->id, "ID ghi chu")->required();
        down->add_option("-o,--output", opts->out, "Tep dich (mac dinh: ten goc)");
        down->add_flag("--force", opts->force, "Ghi de tep da co");
        down->callback([opts]
                       {
    const Session s = current_session();
    const auto account = unlock(s);
    const auto path = download_file(make_api_client(s), account.uk, opts->id,
                                    std::filesystem::u8path(opts->out), opts->force);
    std::cout << "Da luu: " << path.u8string() << "\n"; });

        struct ShareOpts
        {
            std::string id;
            std::uint64_t expires = 3600, max_views = 0;
            bool require_auth = false;
        };
        auto share_opts = std::make_shared<ShareOpts>();
        auto *share = app.add_subcommand("share", "Tao link chia se tam thoi");
        share->add_option("id", share_opts->id, "ID ghi chu")->required();
        share->add_option("--expires", share_opts->expires, "So giay link con hieu luc")
            ->capture_default_str()
            ->check(CLI::Range(1, 30 * 24 * 60 * 60));
        share->add_option("--max-views", share_opts->max_views, "So luot mo (0 = khong gioi han)")
            ->capture_default_str()
            ->check(CLI::Range(0, 1000000));
        share->add_flag("--require-auth", share_opts->require_auth, "Nguoi mo phai dang nhap");
        share->callback([share_opts]
                        {
    const Session s = current_session();
    const auto account = unlock(s);
    std::cout << create_share(make_api_client(s), account.uk, share_opts->id,
                              share_opts->expires, share_opts->max_views,
                              share_opts->require_auth)
              << "\n"; });

        auto open_opts = std::make_shared<DownloadOpts>(); // id = URL
        auto *open = app.add_subcommand("open", "Mo link chia se");
        open->add_option("url", open_opts->id, "Link chia se, dat trong ngoac kep")->required();
        open->add_option("-o,--output", open_opts->out, "Tep dich (mac dinh: ten goc)");
        open->add_flag("--force", open_opts->force, "Ghi de tep da co");
        open->callback([open_opts]
                       {
    // Khong bat buoc dang nhap: chi dung phien neu co va con han.
    std::optional<Session> session;
    try {
      session = current_session();
    } catch (const ClientError&) {
    }
    const auto path = open_share(open_opts->id, std::filesystem::u8path(open_opts->out),
                                 open_opts->force, session ? &*session : nullptr);
    std::cout << "Da luu: " << path.u8string() << "\n"; });

        auto share_id = std::make_shared<std::string>();
        auto *revoke = app.add_subcommand("revoke", "Huy link chia se");
        revoke->add_option("share_id", *share_id, "Phan giua /s/ va # trong link")->required();
        revoke->callback([share_id]
                         {
    revoke_share(session_api(), *share_id);
    std::cout << "Da huy link " << *share_id << "\n"; });

        auto id = std::make_shared<std::string>();
        auto *del = app.add_subcommand("delete", "Xoa ghi chu");
        del->add_option("id", *id, "ID ghi chu")->required();
        del->callback([id]
                      {
    delete_note(session_api(), *id);
    std::cout << "Da xoa " << *id << "\n"; });
    }

} // namespace client