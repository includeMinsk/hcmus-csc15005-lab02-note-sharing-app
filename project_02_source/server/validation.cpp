#include "validation.h"

#include <cctype>

namespace server_util {

std::optional<crypto::Bytes> decode_canonical_base64url(std::string_view text) {
  try {
    crypto::Bytes decoded = crypto::base64url_decode(text);
    if (crypto::base64url_encode(decoded) != text) {
      return std::nullopt;
    }
    return decoded;
  } catch (const crypto::Error&) {
    return std::nullopt;
  }
}

bool is_valid_canonical_id(std::string_view id) {
  if (id.size() != 22) return false;
  auto decoded = decode_canonical_base64url(id);
  return decoded.has_value() && decoded->size() == kIdRawBytes;
}

std::optional<std::string> canonical_id_to_lower_hex(std::string_view id) {
  if (id.size() != 22) return std::nullopt;
  auto decoded = decode_canonical_base64url(id);
  if (!decoded.has_value() || decoded->size() != kIdRawBytes) {
    return std::nullopt;
  }
  std::string hex = crypto::hex_encode(*decoded);
  for (char& ch : hex) {
    ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
  }
  return hex;
}

bool is_valid_wrapped_key(std::string_view text) {
  auto decoded = decode_canonical_base64url(text);
  return decoded.has_value() && decoded->size() == kWrappedKeyRawBytes;
}

bool is_valid_public_key(std::string_view text) {
  auto decoded = decode_canonical_base64url(text);
  if (!decoded.has_value() || decoded->size() != crypto::kX25519KeySize) {
    return false;
  }
  // Tu choi khoa toan byte 0.
  unsigned char acc = 0;
  for (const auto byte : *decoded) acc |= byte;
  return acc != 0;
}

}  // namespace server_util