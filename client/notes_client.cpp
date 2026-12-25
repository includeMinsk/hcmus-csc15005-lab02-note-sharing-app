#include "notes_client.h"

#include <fstream>
#include <sstream>
#include <system_error>

#include "crypto/crypto.h"

namespace client
{
    namespace
    {

        using json = nlohmann::json;
        namespace fs = std::filesystem;

        std::string name_aad(const std::string &note_id)
        {
            return std::string("NoteShare/name/v1") + '\0' + note_id;
        }

        crypto::SecureBytes note_key_of(crypto::ByteView uk, const NoteInfo &note)
        {
            return crypto::unwrap_note_key(uk, crypto::base64url_decode(note.wrapped_nk), note.id);
        }

        // Chan ID la truoc khi ghep vao URL.
        std::string note_path(const std::string &id)
        {
            if (!crypto::is_valid_object_id(id))
                throw ClientError("ID ghi chu khong hop le.");
            return "/api/notes/" + id;
        }

        NoteInfo to_info(const json &j)
        {
            try
            {
                return {j.at("id").get<std::string>(), j.at("enc_name").get<std::string>(),
                        j.at("wrapped_nk").get<std::string>(), j.at("size_bytes").get<std::int64_t>(),
                        j.at("created_at").get<std::int64_t>()};
            }
            catch (const json::exception &)
            {
                throw ClientError("Phan hoi ghi chu tu server khong dung dinh dang.");
            }
        }

    } // namespace

    void upload_note(const ApiClient &api, const std::string &id, const std::string &enc_name,
                     const std::string &wrapped_nk, const std::string &ciphertext)
    {
        const std::string path = note_path(id);
        api.post_json("/api/notes", {{"id", id}, {"enc_name", enc_name}, {"wrapped_nk", wrapped_nk}});
        try
        {
            api.request_ok("PUT", path + "/blob", ciphertext, "application/octet-stream");
        }
        catch (const ApiError &e)
        {
            // Chi don ban ghi pending neu co HTTP response khang dinh upload bi tu
            // choi. Loi mang (status 0) co the xay ra sau khi server da luu blob.
            if (e.http_status() != 0)
            {
                try
                {
                    api.request_ok("DELETE", path);
                }
                catch (const ClientError &)
                {
                    // Giu loi goc cua PUT; note pending co the duoc don sau.
                }
            }
            throw;
        }
    }

    std::vector<NoteInfo> list_notes(const ApiClient &api)
    {
        const json body = api.get_json("/api/notes");
        const auto it = body.find("notes");
        if (it == body.end() || !it->is_array())
        {
            throw ClientError("Phan hoi tu server thieu truong: notes");
        }
        std::vector<NoteInfo> out;
        for (const auto &item : *it)
            out.push_back(to_info(item));
        return out;
    }

    NoteInfo get_note(const ApiClient &api, const std::string &id)
    {
        return to_info(api.get_json(note_path(id)));
    }

    std::string download_blob(const ApiClient &api, const std::string &id)
    {
        return api.request_ok("GET", note_path(id) + "/blob").body;
    }

    void delete_note(const ApiClient &api, const std::string &id)
    {
        api.request_ok("DELETE", note_path(id));
    }

    std::string encrypt_name(crypto::ByteView note_key, const std::string &note_id,
                             const std::string &name)
    {
        const std::string aad = name_aad(note_id);
        return crypto::base64url_encode(crypto::seal(note_key, std::string_view(aad),
                                                     std::string_view(name)));
    }

    std::string decrypt_name(crypto::ByteView note_key, const std::string &note_id,
                             const std::string &enc_name)
    {
        const std::string aad = name_aad(note_id);
        const crypto::Bytes plain = crypto::open(note_key, std::string_view(aad),
                                                 crypto::base64url_decode(enc_name));
        return std::string(plain.begin(), plain.end());
    }

    std::string note_name(crypto::ByteView uk, const NoteInfo &note)
    {
        return decrypt_name(note_key_of(uk, note), note.id, note.enc_name);
    }

    bool is_safe_file_name(const std::string &name)
    {
        if (name.empty() || name.size() > 255 || name == "." || name == "..")
            return false;
        for (const unsigned char c : name)
        {
            if (c < 0x20 || c == 0x7f)
                return false;
            if (std::string_view("/\\:*?\"<>|").find(static_cast<char>(c)) != std::string_view::npos)
            {
                return false;
            }
        }
        return true;
    }

    void commit_download(const fs::path &temp, const fs::path &out, bool overwrite)
    {
        std::error_code ec;
        if (!overwrite)
        {
            // Same-directory hard link is an atomic no-replace operation.
            // The temp and destination are siblings, so they share a volume.
            fs::create_hard_link(temp, out, ec);
            if (ec)
                throw ClientError("Khong tao duoc tep dich (tep co the da ton tai): " + ec.message());
            fs::remove(temp, ec);
            if (ec)
                throw ClientError("Da tao tep dich nhung khong xoa duoc tep tam: " + ec.message());
            return;
        }

        const bool destination_exists = fs::exists(out, ec);
        if (ec)
            throw ClientError("Khong kiem tra duoc tep dich: " + ec.message());
        if (!destination_exists)
        {
            fs::rename(temp, out, ec);
            if (ec)
                throw ClientError("Khong the hoan tat tep dich: " + ec.message());
            return;
        }

        fs::path backup = out;
        backup += "." + crypto::base64url_encode(crypto::random_bytes(6)) + ".bak";
        fs::rename(out, backup, ec);
        if (ec)
            throw ClientError("Khong the thay tep dich cu: " + ec.message());
        fs::rename(temp, out, ec);
        if (ec)
        {
            const std::string commit_error = ec.message();
            std::error_code restore_error;
            fs::rename(backup, out, restore_error);
            if (restore_error)
                throw ClientError("Khong the ghi tep moi va khong the khoi phuc tep cu; ban sao cu o " +
                                  backup.u8string());
            throw ClientError("Khong the hoan tat tep dich: " + commit_error);
        }
        fs::remove(backup, ec);
        if (ec)
            throw ClientError("Da cap nhat tep dich nhung khong xoa duoc ban sao tep cu: " +
                              backup.u8string());
    }

    std::string upload_file(const ApiClient &api, crypto::ByteView uk, const fs::path &file)
    {
        std::error_code ec;
        if (!fs::is_regular_file(file, ec))
            throw ClientError("Khong tim thay tep can tai len.");
        const auto size = fs::file_size(file, ec);
        if (ec || size > kMaxPlainFileBytes)
            throw ClientError("Tep khong doc duoc hoac lon hon 50 MiB.");

        const std::string name = file.filename().u8string();
        if (!is_safe_file_name(name))
            throw ClientError("Ten tep khong hop le.");

        std::ifstream in(file, std::ios::binary);
        if (!in)
            throw ClientError("Khong mo duoc tep can tai len.");

        const std::string id = crypto::new_object_id();
        const crypto::SecureBytes nk = crypto::generate_note_key();
        std::ostringstream cipher(std::ios::out | std::ios::binary);
        crypto::encrypt_stream(nk, in, cipher);

        upload_note(api, id, encrypt_name(nk, id, name),
                    crypto::base64url_encode(crypto::wrap_note_key(uk, nk, id)), cipher.str());
        return id;
    }

    fs::path save_note(crypto::ByteView nk, const std::string &id, const std::string &enc_name,
                       const std::function<std::string()> &fetch_blob, fs::path out,
                       bool overwrite)
    {
        if (out.empty())
        {
            const std::string name = decrypt_name(nk, id, enc_name);
            if (!is_safe_file_name(name))
                throw ClientError("Ten tep goc khong an toan, hay dung -o.");
            out = fs::u8path(name);
        }
        if (!overwrite && fs::exists(out))
        {
            throw ClientError("Tep dich da ton tai. Dung --force de ghi de hoac -o de doi ten.");
        }

        std::istringstream cipher(fetch_blob(), std::ios::in | std::ios::binary);

        fs::path temp = out;
        temp += "." + crypto::base64url_encode(crypto::random_bytes(6)) + ".part";
        try
        {
            std::ofstream os(temp, std::ios::binary | std::ios::trunc);
            if (!os)
                throw ClientError("Khong tao duoc tep dich.");
            crypto::decrypt_stream(nk, cipher, os);
            os.close();
            if (!os)
                throw ClientError("Ghi tep that bai.");
            commit_download(temp, out, overwrite);
        }
        catch (...)
        {
            std::error_code ec;
            fs::remove(temp, ec);
            throw;
        }
        return out;
    }

    fs::path download_file(const ApiClient &api, crypto::ByteView uk, const std::string &id,
                           fs::path out, bool overwrite)
    {
        const NoteInfo note = get_note(api, id);
        if (note.id != id)
            throw ClientError("Server tra ve sai ghi chu.");
        const crypto::SecureBytes nk = note_key_of(uk, note);
        return save_note(nk, id, note.enc_name, [&]
                         { return download_blob(api, id); }, std::move(out), overwrite);
    }

} // namespace client