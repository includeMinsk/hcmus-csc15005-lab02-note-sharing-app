// Khung client CLI (A3 cua TV2 se phat trien tiep).
#include <CLI/CLI.hpp>

#include <iostream>

#include "crypto/toolchain.h"

int main(int argc, char** argv) {
  CLI::App app{"Lab02 - ung dung chia se ghi chu"};
  app.require_subcommand(0, 1);

  auto* info = app.add_subcommand("info", "Hien thi thong tin thu vien");
  CLI11_PARSE(app, argc, argv);

  if (info->parsed()) {
    std::cout << crypto::openssl_version() << "\n"
              << "Argon2id: " << (crypto::argon2id_available() ? "co" : "khong") << "\n";
  }
  return 0;
}
