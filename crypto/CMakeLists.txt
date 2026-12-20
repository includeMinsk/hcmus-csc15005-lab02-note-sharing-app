add_library(crypto STATIC src/crypto.cpp)
target_include_directories(crypto PUBLIC include)
target_link_libraries(crypto PUBLIC OpenSSL::Crypto)
