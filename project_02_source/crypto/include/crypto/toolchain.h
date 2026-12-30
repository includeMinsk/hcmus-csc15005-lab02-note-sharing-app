#pragma once

namespace crypto {

// Chuoi phien ban OpenSSL dang link.
const char* openssl_version();

// true neu OpenSSL dang link ho tro Argon2id (can >= 3.2).
bool argon2id_available();

}  // namespace crypto