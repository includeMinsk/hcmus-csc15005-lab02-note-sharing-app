#include "jwt_util.h"

#include <nlohmann/json.hpp>
#include <string_view>

#include "crypto/crypto.h"

namespace client {

std::optional<std::int64_t> jwt_expiry(const std::string& token) {
  const auto d1 = token.find('.');
  if (d1 == std::string::npos) return std::nullopt;
  const auto d2 = token.find('.', d1 + 1);
  if (d2 == std::string::npos) return std::nullopt;
  try {
    const crypto::Bytes payload =
        crypto::base64url_decode(std::string_view(token).substr(d1 + 1, d2 - d1 - 1));
    const auto j = nlohmann::json::parse(payload.begin(), payload.end());
    const auto it = j.find("exp");
    if (it == j.end() || !it->is_number_integer()) return std::nullopt;
    return it->get<std::int64_t>();
  } catch (const std::exception&) {
    return std::nullopt;
  }
}

}  // namespace client
