#include <gtest/gtest.h>
#include <httplib.h>

#include <string>
#include <thread>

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

} // namespace