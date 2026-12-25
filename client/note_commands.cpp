// note_commands.cpp - Lenh list, delete (C1), upload, download (B3).
#include <ctime>
#include <iostream>
#include <memory>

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

        auto id = std::make_shared<std::string>();
        auto *del = app.add_subcommand("delete", "Xoa ghi chu");
        del->add_option("id", *id, "ID ghi chu")->required();
        del->callback([id]
                      {
    delete_note(session_api(), *id);
    std::cout << "Da xoa " << *id << "\n"; });
    }

} // namespace client