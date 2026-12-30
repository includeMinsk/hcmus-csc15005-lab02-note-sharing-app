// jwt_util.h - Doc han dung (claim "exp") cua JWT de bao het han ma khong can goi server.
// CANH BAO: KHONG xac thuc chu ky (client khong co secret). Chi dung de hien thi/nhac nho;
// server van la noi quyet dinh token co hop le hay khong.
#pragma once

#include <cstdint>
#include <optional>
#include <string>

namespace client {

std::optional<std::int64_t> jwt_expiry(const std::string& token);

}  // namespace client
