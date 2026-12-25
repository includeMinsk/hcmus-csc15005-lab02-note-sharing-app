// commands.h - Diem mo rong cua CLI. Moi nhom lenh dang ky mot ham, main.cpp goi lan luot.
//   A3 (TV2): register_auth_commands  - register, login, logout, whoami
//   C1/B3/C2 (TV3): them register_note_commands(CLI::App&)  - upload, download, list, delete, share
//   D2 (TV4): register_e2e_commands   - fingerprint, send, inbox, receive
// Lenh can khoa: require_session -> read_password -> unlock_session_keys (xem auth_flow.h).
#pragma once

#include <CLI/CLI.hpp>

namespace client
{

    void register_auth_commands(CLI::App &app);
    void register_note_commands(CLI::App &app);
    void register_e2e_commands(CLI::App &app);

} // namespace client
