#pragma once

#include <httplib.h>

#include <cstddef>
#include <functional>
#include <optional>
#include <string>

#include "db.h"

namespace server_api
{

    using Authenticator =
        std::function<std::optional<std::string>(const httplib::Request &)>;

    inline constexpr std::size_t kMaxNoteBlobBytes = 51ULL * 1024ULL * 1024ULL;

    // Registers C1-C3a note and share endpoints. For /s/{share_id},
    // authentication is enforced only when require_auth != 0.
    void register_note_routes(httplib::Server &server, server_db::Database &db,
                              Authenticator authenticator,
                              std::size_t max_blob_bytes = kMaxNoteBlobBytes);

} // namespace server_api