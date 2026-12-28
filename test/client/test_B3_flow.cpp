#include <gtest/gtest.h>
#include <httplib.h>
#include <sqlite3.h>

#include <fstream>
#include <iterator>
#include <thread>

#include "crypto/crypto.h"
#include "db.h"
#include "notes_client.h"
#include "notes_api.h"

namespace
{

    namespace fs = std::filesystem;
    constexpr char kUser[] = "AAAAAAAAAAAAAAAAAAAAAA";

    std::string read_all(const fs::path &p)
    {
        std::ifstream in(p, std::ios::binary);
        return std::string(std::istreambuf_iterator<char>(in), {});
    }

    class NoteFlowTest : public ::testing::Test
    {
    protected:
        void SetUp() override
        {
            dir_ = fs::temp_directory_path() /
                   ("b3_" + crypto::base64url_encode(crypto::random_bytes(8)));
            std::string error;
            ASSERT_TRUE(db_.open((dir_ / "t.db").string(), (dir_ / "blobs").string(), error)) << error;
            db_.with_db([](sqlite3 *c)
                        { return sqlite3_exec(c,
                                              "INSERT INTO users VALUES('AAAAAAAAAAAAAAAAAAAAAA','a','s',1,1,1,"
                                              "'h','s',1,1,1,'p','u','w',1)",
                                              nullptr, nullptr, nullptr); });
            server_.Get("/ready", [](const httplib::Request &, httplib::Response &res)
                        { res.status = 204; });
            server_api::register_note_routes(server_, db_, [](const httplib::Request &)
                                             { return std::optional<std::string>(kUser); });
            const int port = server_.bind_to_any_port("127.0.0.1");
            ASSERT_GT(port, 0);
            thread_ = std::thread([this]
                                  { server_.listen_after_bind(); });
            url_ = "http://127.0.0.1:" + std::to_string(port);
            httplib::Client readiness("127.0.0.1", port);
            bool ready = false;
            for (int attempt = 0; attempt < 100 && !ready; ++attempt)
            {
                ready = readiness.Get("/ready") != nullptr;
                if (!ready)
                    std::this_thread::yield();
            }
            ASSERT_TRUE(ready) << "test HTTP server did not start";
        }

        void TearDown() override
        {
            server_.stop();
            thread_.join();
            std::error_code ec;
            fs::remove_all(dir_, ec);
        }

        fs::path write(const std::string &name, const std::string &data)
        {
            const fs::path p = dir_ / fs::u8path(name);
            std::ofstream(p, std::ios::binary) << data;
            return p;
        }

        server_db::Database db_;
        httplib::Server server_;
        std::thread thread_;
        fs::path dir_;
        std::string url_;
        crypto::SecureBytes uk_ = crypto::random_secure(32);
    };

    TEST_F(NoteFlowTest, RoundTripAndServerSeesNoPlaintext)
    {
        const client::ApiClient api(url_);
        const std::string name = "ghi ch\xc3\xba.txt";
        for (const std::size_t n : {std::size_t{0}, std::size_t{200000}})
        {
            const std::string data(n, 'A');
            const std::string id = client::upload_file(api, uk_, write(name, data));

            const client::NoteInfo info = client::get_note(api, id);
            EXPECT_EQ(info.enc_name.find("ghi"), std::string::npos);
            EXPECT_EQ(client::note_name(uk_, info), name);
            if (n > 0)
            {
                EXPECT_EQ(client::download_blob(api, id).find(std::string(64, 'A')), std::string::npos);
            }

            const fs::path out = dir_ / ("out" + std::to_string(n));
            client::download_file(api, uk_, id, out, false);
            EXPECT_EQ(read_all(out), data);
        }
    }

    TEST_F(NoteFlowTest, WrongKeyTamperingAndOverwrite)
    {
        const client::ApiClient api(url_);
        const std::string id = client::upload_file(api, uk_, write("a.txt", std::string(100000, 'x')));
        const fs::path out = dir_ / "out.txt";

        const crypto::SecureBytes other = crypto::random_secure(32);
        EXPECT_THROW(client::download_file(api, other, id, out, false), crypto::Error);

        EXPECT_THROW(client::download_file(api, uk_, id, write("keep", "old"), false),
                     client::ClientError);
        EXPECT_EQ(read_all(dir_ / "keep"), "old");

        const fs::path overwrite = write("overwrite.txt", "old content");
        client::download_file(api, uk_, id, overwrite, true);
        EXPECT_EQ(read_all(overwrite), std::string(100000, 'x'));

        // Sua byte cuoi cua blob tren server: khoi dau van dung, khoi cuoi sai.
        const fs::path blob = *db_.blob_path_for(id);
        std::string bytes = read_all(blob);
        bytes.back() = static_cast<char>(bytes.back() ^ 1);
        std::ofstream(blob, std::ios::binary | std::ios::trunc) << bytes;
        EXPECT_THROW(client::download_file(api, uk_, id, out, false), crypto::Error);
        EXPECT_FALSE(fs::exists(out));
        for (const auto &e : fs::directory_iterator(dir_))
            EXPECT_NE(e.path().extension(), ".part");
    }

    TEST_F(NoteFlowTest, ForceDoesNotReplaceDirectory)
    {
        const client::ApiClient api(url_);
        const std::string id = client::upload_file(
            api, uk_, write("directory-guard.txt", std::string(1000, 'z')));

        const fs::path destination = dir_ / "destination-dir";
        fs::create_directory(destination);

        EXPECT_THROW(client::download_file(api, uk_, id, destination, true),
                     client::ClientError);
        EXPECT_TRUE(fs::is_directory(destination));

        for (const auto &entry : fs::directory_iterator(dir_))
            EXPECT_NE(entry.path().extension(), ".part");
    }

    TEST(NoteFileName, RejectsPaths)
    {
        for (const char *bad : {"", "..", "../a", "a/b", "a\\b", "C:x", "a\nb"})
        {
            EXPECT_FALSE(client::is_safe_file_name(bad)) << bad;
        }
        EXPECT_TRUE(client::is_safe_file_name("bao cao.pdf"));
    }

} // namespace