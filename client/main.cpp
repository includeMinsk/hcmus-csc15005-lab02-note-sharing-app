// Client CLI. Moi nhom lenh nam o mot file rieng va dang ky qua commands.h.
#include <CLI/CLI.hpp>

#include <iostream>

#include "api_client.h"
#include "commands.h"
#include "crypto/crypto.h"
#include "crypto/toolchain.h"

int main(int argc, char** argv) {
  CLI::App app{"Lab02 - ung dung chia se ghi chu"};
  app.require_subcommand(0, 1);

  app.add_subcommand("info", "Hien thi thong tin thu vien")->callback([] {
    std::cout << crypto::openssl_version() << "\n"
              << "Argon2id: " << (crypto::argon2id_available() ? "co" : "khong") << "\n";
  });

  client::register_auth_commands(app);
  client::register_note_commands(app);  // TV3: C1 CLI (B3, C2, C3a them sau)
  // TV4: client::register_e2e_commands(app);    (D2)

  argv = app.ensure_utf8(argv);  // Windows: giu dung ten tep co dau

  try {
    app.parse(argc, argv);
    if (app.get_subcommands().empty()) std::cout << app.help();
  } catch (const CLI::ParseError& e) {
    return app.exit(e);
  } catch (const client::ApiError& e) {
    std::cerr << "Loi: " << client::describe_api_error(e) << "\n";
    return 1;
  } catch (const client::ClientError& e) {
    std::cerr << "Loi: " << e.what() << "\n";
    return 1;
  } catch (const crypto::Error& e) {
    std::cerr << "Loi mat ma: " << e.what() << "\n";
    return 1;
  } catch (const std::exception& e) {
    std::cerr << "Loi khong mong doi: " << e.what() << "\n";
    return 1;
  }
  return 0;
}