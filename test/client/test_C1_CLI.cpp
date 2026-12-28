#include <gtest/gtest.h>
#include <httplib.h>
#include "crypto/crypto.h"
#include <fstream>
#include <filesystem>
#include <iterator>
#include <string>
#include <thread>

#include <nlohmann/json.hpp>

#include "notes_client.h"

namespace
{

    constexpr char kId[] = "AAAAAAAAAAAAAAAAAAAAAA";

    TEST(NotesClient, DeletesPendingNoteWhenBlobUploadIsRejected)
    {
        httplib::Server server;
        bool deleted = false;
        server.Get("/ready", [](const httplib::Request &, httplib::Response &res)
                   { res.status = 204; });
        server.Post("/api/notes", [](const httplib::Request &, httplib::Response &res)
                    { res.status = 201; });
        server.Put(R"(/api/notes/([^/]+)/blob)",
                   [](const httplib::Request &, httplib::Response &res)
                   { res.status = 500; });
        server.Delete(R"(/api/notes/([^/]+))",
                      [&deleted](const httplib::Request &, httplib::Response &res)
                      {
                          deleted = true;
                          res.status = 204;
                      });
        const int port = server.bind_to_any_port("127.0.0.1");
        std::thread worker([&server]
                           { server.listen_after_bind(); });

        const client::ApiClient api("http://127.0.0.1:" + std::to_string(port));
        httplib::Client readiness("127.0.0.1", port);
        bool ready = false;
        for (int attempt = 0; attempt < 100 && !ready; ++attempt)
        {
            ready = readiness.Get("/ready") != nullptr;
            if (!ready)
                std::this_thread::yield();
        }
        ASSERT_TRUE(ready);
        EXPECT_THROW(client::upload_note(api, kId, "n", "k", "data"), client::ApiError);
        server.stop();
        worker.join();
        EXPECT_TRUE(deleted);
    }

    TEST(NotesClient, RejectsBadIdBeforeSending)
    {
        const client::ApiClient api("http://127.0.0.1:1");
        try
        {
            client::delete_note(api, "../x");
            FAIL() << "phai nem loi";
        }
        catch (const client::ApiError &)
        {
            FAIL() << "khong duoc goi mang";
        }
        catch (const client::ClientError &)
        {
        }
    }

    TEST(NotesClient, C2RejectsMalformedShareUrls)
    {
        EXPECT_THROW(client::open_share("https://host/s/AAAAAAAAAAAAAAAAAAAAAA#AAAA", {}, false),
                     client::ClientError);
        EXPECT_THROW(client::open_share("http://127.0.0.1:1/s/not-valid#AAAA", {}, false),
                     client::ClientError);
        EXPECT_THROW(client::open_share("http://127.0.0.1:1/s/AAAAAAAAAAAAAAAAAAAAAA#", {}, false),
                     client::ClientError);
        EXPECT_THROW(client::open_share("http://127.0.0.1:1/s/AAAAAAAAAAAAAAAAAAAAAA#AAAA#BBBB", {}, false),
                     client::ClientError);
    }

    TEST(NotesClient, C2CreateUrlAndOpenEncryptedShare)
    {
        const std::string id = crypto::new_object_id();
        const std::string share_id = crypto::new_object_id();
        const crypto::SecureBytes uk = crypto::SecureBytes(crypto::Bytes(32, 7));
        const crypto::SecureBytes nk = crypto::generate_note_key();
        const std::string enc_name = client::encrypt_name(nk, id, "shared.txt");
        const std::string wrapped_nk = crypto::base64url_encode(
            crypto::wrap_note_key(uk, nk, id));

        httplib::Server server;
        server.Get("/ready", [](const httplib::Request &, httplib::Response &res)
                   { res.status = 204; });
        server.Get("/api/notes/" + id,
                   [&id, &enc_name, &wrapped_nk](const httplib::Request &, httplib::Response &res)
                   {
                       nlohmann::json body{{"id", id},
                                           {"enc_name", enc_name},
                                           {"wrapped_nk", wrapped_nk},
                                           {"size_bytes", 0},
                                           {"created_at", 1}};
                       res.set_content(body.dump(), "application/json");
                   });
        server.Post("/api/notes/" + id + "/shares",
                    [&share_id](const httplib::Request &, httplib::Response &res)
                    {
                        nlohmann::json body{{"share_id", share_id}, {"expires_at", 9999999999LL}};
                        res.status = 201;
                        res.set_content(body.dump(), "application/json");
                    });

        const crypto::Bytes plain_bytes = crypto::Bytes{'h', 'e', 'l', 'l', 'o'};
        const crypto::Bytes ciphertext = crypto::encrypt_buffer(nk, plain_bytes);
        const std::string cipher(ciphertext.begin(), ciphertext.end());
        server.Get("/s/" + share_id,
                   [&id, &enc_name, &cipher](const httplib::Request &, httplib::Response &res)
                   {
                       res.set_header("X-Note-Id", id);
                       res.set_header("X-Enc-Name", enc_name);
                       res.set_header("Cache-Control", "no-store");
                       res.set_content(cipher, "application/octet-stream");
                   });

        const int port = server.bind_to_any_port("127.0.0.1");
        std::thread worker([&server]
                           { server.listen_after_bind(); });
        const std::string base = "http://127.0.0.1:" + std::to_string(port);

        httplib::Client readiness("127.0.0.1", port);
        bool ready = false;
        for (int attempt = 0; attempt < 100 && !ready; ++attempt)
        {
            ready = readiness.Get("/ready") != nullptr;
            if (!ready)
                std::this_thread::yield();
        }
        ASSERT_TRUE(ready);

        const client::ApiClient api(base);
        const std::string url = client::create_share(api, uk, id, 3600, 1);
        EXPECT_EQ(url, base + "/s/" + share_id + "#" + crypto::base64url_encode(nk));

        const auto dir = std::filesystem::temp_directory_path() /
                         ("noteshare_c2_" + crypto::new_object_id());
        std::filesystem::create_directories(dir);
        const auto out = dir / "opened.txt";
        const auto saved = client::open_share(url, out, true);
        EXPECT_EQ(saved, out);

        std::ifstream in(out, std::ios::binary);
        const std::string opened((std::istreambuf_iterator<char>(in)),
                                 std::istreambuf_iterator<char>());
        EXPECT_EQ(opened, "hello");

        server.stop();
        worker.join();
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
    
    TEST(NotesClient, C2OpenRejectsDirectoryBeforeRequest)
    {
        const auto dir = std::filesystem::temp_directory_path() /
                         ("noteshare_c2_dir_" + crypto::new_object_id());
        std::filesystem::create_directory(dir);

        const std::string nk = crypto::base64url_encode(crypto::random_secure(32));
        const std::string url = "http://127.0.0.1:1/s/" + crypto::new_object_id() + "#" + nk;

        EXPECT_THROW(client::open_share(url, dir, true), client::ClientError);
        EXPECT_TRUE(std::filesystem::is_directory(dir));

        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }

} // namespace