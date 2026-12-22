add_library(crypto STATIC
  src/crypto.cpp      # A0: kiem tra toolchain (openssl_version, argon2id_available)
  src/util.cpp
  src/random.cpp
  src/kdf.cpp
  src/aead.cpp
  src/x25519.cpp
  src/chunked.cpp
  src/keywrap.cpp
  src/e2e.cpp
  src/account.cpp
)
target_include_directories(crypto PUBLIC include)
target_link_libraries(crypto PUBLIC OpenSSL::Crypto)
