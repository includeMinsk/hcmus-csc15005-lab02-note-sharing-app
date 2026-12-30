// client_error.h - Loi chung cua client (message da la tieng Viet khong dau, in thang cho nguoi dung).
#pragma once

#include <stdexcept>

namespace client {

class ClientError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

}  // namespace client
