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

    // Registers C1 note endpoints. The authenticator must return the authenticated
    // user's canonical ID, or nullopt when the request is unauthenticated/invalid.
    void register_note_routes(httplib::Server &server, server_db::Database &db,
                              Authenticator authenticator,
                              std::size_t max_blob_bytes = kMaxNoteBlobBytes);

} // namespace server_api