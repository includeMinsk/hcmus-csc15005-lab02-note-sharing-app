// Tien ich dung chung cho test crypto.
#pragma once
#include <string>

#include "crypto/crypto.h"

inline crypto::Bytes from_hex(const std::string& hex) {
  crypto::Bytes out;
  for (std::size_t i = 0; i + 1 < hex.size(); i += 2) {
    out.push_back(static_cast<std::uint8_t>(std::stoi(hex.substr(i, 2), nullptr, 16)));
  }
  return out;
}

inline std::string to_hex(crypto::ByteView v) { return crypto::hex_encode(v); }

inline crypto::Bytes bytes_of(const std::string& s) { return crypto::Bytes(s.begin(), s.end()); }

// Kiem tra mot lenh nem crypto::Error voi ma mong doi.
#define EXPECT_CRYPTO_ERROR(stmt, expected_code)                      \
  do {                                                                \
    try {                                                             \
      stmt;                                                           \
      ADD_FAILURE() << "expected crypto::Error";                      \
    } catch (const crypto::Error& e) {                                \
      EXPECT_EQ(e.code(), expected_code) << e.what();                 \
    }                                                                 \
  } while (0)
