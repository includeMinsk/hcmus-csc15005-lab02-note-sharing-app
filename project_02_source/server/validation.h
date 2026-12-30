#pragma once

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

#include "crypto/crypto.h"

namespace server_util {

// Kich thuoc byte tho chuan theo crypto/keywrap.h va G0 v2:
inline constexpr std::size_t kIdRawBytes = 16;  // base64url khong dem -> 22 ky tu
inline constexpr std::size_t kWrappedKeyRawBytes =
    crypto::kAesGcmNonceSize + crypto::kKeySize + crypto::kAesGcmTagSize;  // 60 byte -> 80 ky tu

// Giai ma base64url chuan (khong dem) qua thu vien crypto.
// Tra std::nullopt neu sai ky tu/dem hoac ma hoa lai khong khop chuoi goc.
std::optional<crypto::Bytes> decode_canonical_base64url(std::string_view text);

// Kiem tra ID do client/server sinh (user_id, note_id, msg_id, share_id):
// dung 22 ky tu, giai ma ve 16 byte, ma hoa lai khop y het chuoi cu.
bool is_valid_canonical_id(std::string_view id);

// Chuyen canonical ID (22 ky tu base64url) thanh hex thuong 32 ky tu.
// Dung de dat ten file an toan tren he thong tep khong phan biet hoa/thuong (Windows NTFS).
std::optional<std::string> canonical_id_to_lower_hex(std::string_view id);

// Kiem tra khoa da boc (wrapped_uk, wrapped_private_key, wrapped_nk): 60 byte (80 ky tu).
bool is_valid_wrapped_key(std::string_view text);

// Kiem tra khoa cong khai X25519 (public_key, eph_pk): 32 byte.
bool is_valid_public_key(std::string_view text);

}  // namespace server_util