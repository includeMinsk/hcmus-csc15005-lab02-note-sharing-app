// Khung server (A1 se phat trien tiep). Hien tai chi kiem tra link du thu vien.
#include <httplib.h>
#include <sqlite3.h>

#include <iostream>

#include "crypto/toolchain.h"

int main() {
  std::cout << "server skeleton | sqlite " << sqlite3_libversion() << " | "
            << crypto::openssl_version() << "\n";

  httplib::Server svr;
  svr.Get("/health", [](const httplib::Request&, httplib::Response& res) {
    res.set_content("ok", "text/plain");
  });
  std::cout << "Server chua duoc bat. (Khung build: chua goi svr.listen)\n";
  return 0;
}
