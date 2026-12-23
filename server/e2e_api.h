#pragma once

#include <httplib.h>

#include <cstddef>

#include "db.h"
#include "notes_api.h"

namespace server_api {

// Dang ky cac route HTTP phia server thuoc D2 (G0 muc 6 va G0-chot-quyet-dinh-v2 muc 4):
//   - GET  /api/users/{username}/public-key
//   - POST /api/e2e/send
//   - GET  /api/e2e/inbox
//   - GET  /api/e2e/inbox/{msg_id}/blob
//
// Tat ca route deu yeu cau xac thuc qua `authenticator` (tra ve canonical user_id
// cua nguoi goi, hoac std::nullopt neu chua dang nhap / JWT khong hop le).
void register_e2e_routes(httplib::Server& server, server_db::Database& db,
                         Authenticator authenticator,
                         std::size_t max_blob_bytes = kMaxNoteBlobBytes);

}  // namespace server_api

