// auth_flow.h - Luong dang ky / dang nhap phia client (A3). Dung B2 (crypto/account.h) va API cua A2.
// Cac lenh khac (C1 CLI, B3, C2, D2) dung require_session + make_api_client + unlock_session_keys.
#pragma once

#include <cstdint>
#include <optional>
#include <string_view>

#include "api_client.h"
#include "crypto/account.h"
#include "session_store.h"

namespace client {

inline constexpr std::size_t kMinPasswordLength = 8;

// Quy tac giong server (3..64 ky tu, chu so, '_', '.', '-'). Kiem tra som de khoi ton mot lan goi mang.
bool is_valid_username(std::string_view username);

// Dang ky: sinh khoa (B2) roi POST /api/auth/register. Tra ve tai khoan da mo khoa trong RAM.
// Mat khau ngan hon kMinPasswordLength hoac username sai -> ClientError (chua goi mang).
crypto::UnlockedAccount register_account(const ApiClient& api, std::string_view username,
                                         std::string_view password);

// Dang nhap: GET salt -> kiem tra tham so KDF -> POST login -> mo khoa de xac nhan du lieu server.
// Tra ve Session (chua luu). Sai thong tin -> ApiError(401, "invalid_credentials").
Session login(const ApiClient& api, std::string_view username, std::string_view password);

// Mo UK va khoa rieng tu phien da luu + mat khau (khong goi mang).
// Sai mat khau -> ClientError.
crypto::UnlockedAccount unlock_session_keys(const Session& session, std::string_view password);

// Han dung cua token (giay Unix) neu doc duoc. Khong xac thuc chu ky.
std::optional<std::int64_t> session_expiry(const Session& session);
bool is_session_expired(const Session& session, std::int64_t now_unix);

// Doc phien da luu; chua dang nhap hoac het han -> ClientError voi huong dan cu the.
Session require_session(const SessionStore& store);
ApiClient make_api_client(const Session& session);

std::int64_t now_unix();

}  // namespace client
