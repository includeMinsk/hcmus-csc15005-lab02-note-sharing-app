// notes_client.h - C1 (client): goi API ghi chu (docs/C1-api.md).
// Phan 1 (C1) chi chuyen du lieu DA MA HOA. Phan 2 (B3) ma hoa/giai ma, C2/D2 dung lai.
// Moi ghi chu co mot NK: NK ma hoa noi dung va ten tep, UK boc NK.
// enc_name = base64url(seal(NK, "NoteShare/name/v1" 0x00 note_id, ten_tep_UTF8)).
#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <vector>

#include "api_client.h"
#include "crypto/types.h"
#include "session_store.h"

namespace client
{

    struct NoteInfo
    {
        std::string id;
        std::string enc_name;
        std::string wrapped_nk;
        std::int64_t size_bytes = 0;
        std::int64_t created_at = 0;
    };

    // api phai da co token (make_api_client). Loi -> ApiError / ClientError.
    // upload_note: POST metadata roi PUT blob; chi don pending khi server tra HTTP loi ro rang.
    void upload_note(const ApiClient &api, const std::string &id, const std::string &enc_name,
                     const std::string &wrapped_nk, const std::string &ciphertext);
    std::vector<NoteInfo> list_notes(const ApiClient &api);
    NoteInfo get_note(const ApiClient &api, const std::string &id);
    std::string download_blob(const ApiClient &api, const std::string &id);
    void delete_note(const ApiClient &api, const std::string &id);

    // ---- B3: ma hoa / giai ma ----

    inline constexpr std::uintmax_t kMaxPlainFileBytes = 50ULL * 1024 * 1024;

    std::string encrypt_name(crypto::ByteView note_key, const std::string &note_id,
                             const std::string &name);
    // Sai khoa / sai id / bi sua -> crypto::Error.
    std::string decrypt_name(crypto::ByteView note_key, const std::string &note_id,
                             const std::string &enc_name);
    std::string note_name(crypto::ByteView uk, const NoteInfo &note);

    // Ten sau giai ma co the do nguoi khac dat (C2, D2): chi nhan ten tep don, khong duong dan.
    bool is_safe_file_name(const std::string &name);

    // Phan chung cua download_file va receive_note (D2): giai ma ghi chu bang NK roi luu tep.
    // fetch_blob chi duoc goi sau khi da chac chan tep dich hop le.
    // out rong -> dung ten goc trong thu muc hien tai. Khong ghi de neu overwrite = false.
    // Giai ma vao tep tam, chi doi ten khi toan bo du lieu da duoc xac thuc.
    std::filesystem::path save_note(crypto::ByteView note_key, const std::string &note_id,
                                    const std::string &enc_name,
                                    const std::function<std::string()> &fetch_blob,
                                    std::filesystem::path out, bool overwrite);

    // Tra ve note_id moi.
    std::string upload_file(const ApiClient &api, crypto::ByteView uk,
                            const std::filesystem::path &file);
    // Quy tac out/overwrite nhu save_note.
    std::filesystem::path download_file(const ApiClient &api, crypto::ByteView uk,
                                        const std::string &id, std::filesystem::path out,
                                        bool overwrite);

    // ---- C2: URL chia se tam thoi ----

    // NK duoc ghep sau dau '#'; server chi tao share_id, luu expires_at/max_views/require_auth.
    std::string create_share(const ApiClient &api, crypto::ByteView uk,
                             const std::string &note_id,
                             std::uint64_t expires_in, std::uint64_t max_views,
                             bool require_auth = false);

    // C3a: chu ghi chu huy link. api phai co token.
    void revoke_share(const ApiClient &api, const std::string &share_id);

    // parse URL, tai blob, giai ma va luu tep. session != nullptr: gui token
    // CHI khi dia chi server cua link trung voi server da dang nhap.
    std::filesystem::path open_share(const std::string &url,
                                     std::filesystem::path out, bool overwrite,
                                     const Session *session = nullptr);

} // namespace client