# Hướng dẫn viết báo cáo Lab02 — Phân công theo thành viên

Tài liệu này tổng hợp yêu cầu từ đề bài PDF (`Lab02`), đối chiếu với trạng thái hiện tại của repo (tính đến commit `46b7c66`, ngày 29/12/2026), và liệt kê cụ thể **mỗi thành viên cần viết những gì** để TV4 ghép thành một file PDF thống nhất.

> **Hạn chót nội bộ (theo `docs/phan-cong-lab02.md`)**
> - Mỗi thành viên gửi phần báo cáo của mình (kèm hình/sơ đồ gốc) cho **TV4** để ghép, hạn gốc **28/12** — cần hoàn tất càng sớm càng tốt trước khi đóng gói ngày **30/12** (nộp **31/12**).
> - Định dạng gửi: **Markdown (`.md`)** hoặc **Word/LaTeX**, sơ đồ xuất ảnh rõ nét (`.png`/`.svg`, hoặc gửi kèm mã `mermaid`/file draw.io gốc để TV4 đồng bộ style).

---

## 0. Quy định chung bắt buộc cho CẢ 4 NGƯỜI

1. **TUYỆT ĐỐI KHÔNG chèn mã nguồn** vào báo cáo (PDF mục 2.2 cấm rõ). Chỉ dùng văn xuôi, bảng, công thức ký hiệu, sơ đồ kiến trúc và sơ đồ luồng.
2. **Đúng sự thật với mã nguồn nộp kèm**: chỉ ghi một chức năng là *"đã triển khai"* khi code đã merge vào `main` và pass test. Tại commit `46b7c66`, toàn bộ `C3a`, `C3b`, `T` đã merge. Phần nào chưa làm phải chuyển sang mục **Giới hạn / Cải tiến tương lai**.
3. **Thư viện & công cụ** (PDF mục 1.3 & 2.2): mỗi người chịu trách nhiệm giải thích **vì sao thư viện mình dùng đạt chuẩn**, được khuyến khích trong thực tế, và **cấu hình/cách dùng đúng** để tránh lỗ hổng.
4. **Con số thực tiễn** (PDF mục 2.2 — Chi tiết cài đặt): nếu có tối ưu hoặc kỹ thuật đặc biệt, nêu **lý do** và **kết quả** (dung lượng tăng thêm, RAM tiết kiệm được, số lần gọi mạng/upload giảm được, % nhanh/nhẹ hơn nếu có đo thực tế).
5. **Quy ước thuật ngữ thống nhất**:
   - Khóa: `MK` (khóa chủ từ Argon2id), `auth_key` (khóa xác thực), `KEK` (khóa bọc khóa), `UK` (khóa kho người dùng), `NK` (khóa ghi chú), `session_key` (khóa phiên E2E).
   - ID đối tượng (canonical `base64url` không đệm, 16 byte = 22 ký tự): `user_id`, `note_id`, `msg_id` (client sinh); `share_id` (server sinh).
   - Thuật toán: `AES-256-GCM`, `Argon2id`, `HKDF-SHA256`, `X25519`, `SHA-256`, `JWT (HS256)`.
   - Giữ nguyên tên endpoint API và lệnh CLI đúng như trong `docs/A2-auth-api.md`, `docs/A3-cli.md`, `docs/C1-api.md`, `docs/D2-api.md`, `docs/D2-cli.md`.

---

## 1. Cấu trúc tổng thể báo cáo cuối (TV4 ghép)

Theo mục 2.2 PDF, báo cáo PDF cuối cùng gồm 6 chương chính:

| Chương | Tên mục | Người viết chính |
|---|---|---|
| **1** | Tổng quan ứng dụng (mục tiêu, mô hình đe dọa, cách chạy, chức năng cơ bản & nâng cao) | **TV4** (ghép tóm tắt lệnh/chức năng từ TV1–TV3) |
| **2** | Thiết kế và kiến trúc (tổng thể, bảng công nghệ & phiên bản, mật mã, CSDL, API, CLI, sơ đồ) | **TV1** (A0, A1, A2) + **TV2** (B1, B2, A3) + **TV3** (C1, B3, C2, C3a) + **TV4** (D1, D2, C3b) |
| **3** | Chi tiết cài đặt (các kỹ thuật, tối ưu, lý do và kết quả thực tiễn) | Từng thành viên viết cho module mình |
| **4** | Thách thức và giải pháp | Từng thành viên viết cho module mình |
| **5** | Kiểm thử (phương pháp, công cụ, ánh xạ 4 nhóm yêu cầu, kết quả) | Từng thành viên cung cấp bảng test của mình; **TV4** tổng hợp bảng chung + log `ctest` cuối |
| **6** | Cải tiến tương lai & giới hạn đã biết | **TV4** tổng hợp (TV1–TV3 gửi thêm ý từ module mình) |

---

## 2. TV1 — Nền tảng, Server, CSDL & Xác thực (`A0`, `A1`, `A2`)

### Nội dung cần viết

1. **Thiết kế & kiến trúc (Chương 2)**
   - **Bảng công cụ, trình biên dịch và thư viện toàn dự án** (lấy từ `docs/build.md` và `vcpkg.json`):
     - Hệ điều hành: Windows (x64)
     - Trình biên dịch: MSVC `19.44.35225` (build code dự án) / `19.44.35207` (build thư viện vcpkg), chuẩn C++17
     - CMake `4.5.2`, vcpkg baseline `27c5bb0a5135fc82649f2634cf0488342fd3b058`
     - Thư viện: `OpenSSL 3.5.10`, `cpp-httplib 0.71.0` (kèm `brotli 1.2.1`), `SQLite3 3.55.0`, `jwt-cpp 0.7.3`, `CLI11 2.7.2`, `nlohmann-json 3.12.0`, `GoogleTest 1.18.0`
     - Đánh giá tính đạt chuẩn & lý do chọn cho **phần của TV1**: `cpp-httplib`, `SQLite3` (prepared statements, foreign keys, WAL), `jwt-cpp` (HS256, `exp`/`iat`/`jti`/`sub`), `nlohmann-json`, `OpenSSL >= 3.2` (hỗ trợ Argon2id).
   - **Kiến trúc server & tách module**: `server/main.cpp`, `db`, `auth`, `notes_api`, `e2e_api`, `cleanup`, `validation`; quản lý cấu hình & bí mật qua biến môi trường (`SERVER_PEPPER`, `JWT_SECRET` ≥ 32 byte — không hardcode, server từ chối khởi động nếu thiếu/ngắn).
   - **Lược đồ cơ sở dữ liệu** (`server/db.cpp`): 4 bảng `users`, `notes`, `shares`, `e2e_msgs`, khóa chính `TEXT` 22 ký tự, `PRAGMA foreign_keys = ON` (`ON DELETE CASCADE`), lưu blob nhị phân thành file trên đĩa thay vì nhét vào SQLite. Nêu rõ cột tham số KDF (`kdf_*`, `server_kdf_*`) được lưu theo từng user để nâng cấp tham số về sau.
   - **Cơ chế xác thực người dùng (`A2`)**:
     - Mô tả 3 endpoint: `GET /api/auth/salt`, `POST /api/auth/register`, `POST /api/auth/login` (dẫn chiếu `docs/A2-auth-api.md`).
     - Server coi `auth_key` như mật khẩu: băm lại bằng **Argon2id** (`19 MiB`, `t=2`, `p=1`) với `server_salt` ngẫu nhiên riêng từng user + `SERVER_PEPPER` (từ biến môi trường).
     - Cơ chế **salt giả ổn định** cho username không tồn tại: `HKDF-SHA256(ikm = pepper, salt = rỗng, info = "NoteShare/fake-salt/v1\0" || username, 16 byte)`.
     - Thiết kế **JWT HS256**: hiệu lực 1 giờ, payload gồm `sub` (`user_id`), `iat`, `exp`, `jti`, gửi qua header `Authorization: Bearer <token>`.
     - Middleware `authenticate_request(req, required)` có **2 chế độ**: bắt buộc (`required = true`) và tùy chọn (`required = false`; hiện mọi route đều dùng chế độ bắt buộc, riêng `/s/{share_id}` chỉ gọi xác thực khi link có `require_auth`).
     - Quy tắc mã lỗi HTTP chuẩn (`400`, `401`, `409`, `500`) và định dạng JSON lỗi thống nhất.

2. **Chi tiết cài đặt & tối ưu (Chương 3)**
   - **Chống dò username (user enumeration) & tấn công thời gian (timing attack)**: trả `200` kèm salt giả ở `/api/auth/salt`; vẫn chạy Argon2id giả khi user không tồn tại ở `/api/auth/login`; dùng `constant_time_equal` khi so sánh hash.
   - **Chuyển ID base64url (22 ký tự) → hex thường (32 ký tự)** khi đặt tên file blob trên đĩa (`server/validation.h`) để an toàn trên filesystem không phân biệt hoa/thường như Windows NTFS.
   - **Bật SQLite WAL mode** (`PRAGMA journal_mode = WAL`) giúp giảm xung đột đọc/ghi đồng thời; dùng **prepared statements** chống SQL injection; `mutex` bảo vệ truy cập DB.
   - **Tránh lộ thông tin & tái sử dụng kết quả**: `register` chấp nhận kiểm tra phạm vi tham số KDF (`65536..1048576 KiB`, `t=3..16`, `p=1..8`), từ chối khóa công khai toàn 0, đặt trần payload server `51 MiB`.

3. **Thách thức và giải pháp (Chương 4)**
   - **Đảm bảo Argon2id trên cả 4 máy**: OpenSSL chỉ hỗ trợ Argon2id từ bản `3.2` → ghim `builtin-baseline` trong vcpkg để cả nhóm build cùng OpenSSL `3.5.10`, viết test `Toolchain.*` kiểm chứng tự động.
   - **Lỗi môi trường build vcpkg trên Windows**: lỗi SSL peer certificate (`curl error 60`) khi gặp VPN/proxy/diệt virus quét HTTPS, hết dung lượng đĩa khi biên dịch OpenSSL, và biến môi trường `VCPKG_ROOT` (xem `docs/build.md`).
   - **Chuyển đổi schema từ auto-increment sang `TEXT PRIMARY KEY` do client sinh** (theo `docs/G0-chot-quyet-dinh-v2.md`) và bổ sung kiểm tra base64url chính tắc + mã lỗi `409`.
   - **Lộ username qua thông báo lỗi / thời gian phản hồi** và cách khắc phục ở bản sửa `A2` (commit `b9a3b6a`).

4. **Kiểm thử (Chương 5)** — phụ trách **18 test case** hiện có:
   - `test/test_toolchain.cpp` (**3 case**): OpenSSL ≥ 3.2, Argon2id khả dụng và dẫn xuất được khóa.
   - `test/server/test_A1.cpp` (**3 case**): kiểm tra canonical ID, idempotent open & an toàn hoa/thường của `blob_path`, `ON DELETE CASCADE`.
   - `test/server/test_A2.cpp` (**2 case**): salt giả ổn định & phân biệt, cấp/xác minh JWT & 2 chế độ middleware.
   - `test/server/test_auth_http.cpp` (**10 case**): đăng ký/đăng nhập, sai mật khẩu vs user không tồn tại phản hồi giống nhau, trùng `username`/`user_id` (`409`), thiếu trường/JSON lỗi (`400`), KDF sai/mặc định, salt ≠ 16 byte, public key toàn 0.
   - *Lưu ý*: ghi rõ giới hạn còn lại (ví dụ `register` trả `409 duplicate_username` nên vẫn có thể dò sự tồn tại username).

5. **Sơ đồ TV1 cần vẽ**
   - **Sơ đồ kiến trúc tổng thể** (Client CLI ↔ `crypto` ↔ HTTP Server ↔ SQLite + Blob storage).
   - **Sơ đồ ERD** 4 bảng `users`, `notes`, `shares`, `e2e_msgs` (ghi rõ PK, FK, `ON DELETE CASCADE`).
   - **Sequence diagram: Đăng ký & Đăng nhập** (từ lúc client gọi `/salt`, dẫn xuất khóa, băm Argon2id + pepper phía server đến khi cấp JWT).

6. **Góp ý cho Chương 6 (Cải tiến tương lai)**: thu hồi JWT phía server (denylist/refresh token), chống dò username ở `/api/auth/register` (rate limit/CAPTCHA/quy trình email), chuyển HTTP sang TLS/HTTPS, hỗ trợ thay đổi `SERVER_PEPPER` (key rotation theo phiên bản).

---

## 3. TV2 — Thư viện `crypto`, Phân cấp khóa & CLI xác thực (`B1`, `B2`, `A3`)

### Nội dung cần viết

1. **Thiết kế & kiến trúc (Chương 2)**
   - **Thiết kế thư viện `crypto` độc lập** (`crypto/include/crypto/`):
     - Tách hoàn toàn khỏi OpenSSL (không header công khai nào include `<openssl/...>`).
     - Kiểu dữ liệu chuẩn (`ByteView`, `Bytes`, `SecureBytes`), cơ chế báo lỗi thống nhất qua `crypto::Error` + `ErrorCode` (`InvalidArgument`, `AuthFailed`, `MalformedData`, `UnsupportedVersion`, ...).
     - **Đánh giá tính đạt chuẩn thư viện/thuật toán** cho phần mật mã: vì sao chọn `AES-256-GCM` (AEAD, NIST SP 800-38D) thay vì ECB/CBC; vì sao dùng `Argon2id` (chống GPU/side-channel, RFC 9106) thay vì SHA-256/MD5/PBKDF2; vì sao dùng `HKDF-SHA256` (RFC 5869), `X25519` (RFC 7748), `Base64URL` không đệm (RFC 4648), `CSPRNG` (`RAND_bytes` của OpenSSL), và `CLI11 2.7.2`.
   - **Cây phân cấp khóa phía client (`B2`)** (từ `docs/G0-thiet-ke.md` & `crypto/include/crypto/account.h`):
     - `password` → `Argon2id(salt, 64 MiB, t=3, p=1)` → `MK`
     - `MK` → `HKDF-SHA256` nhãn `"auth"` → `auth_key` (gửi server); nhãn `"kek"` → `KEK` (không rời client)
     - `KEK` bọc `UK` (32 byte ngẫu nhiên); `UK` bọc khóa riêng `X25519` và từng `NK` (mỗi ghi chú một `NK` ngẫu nhiên 32 byte).
     - Lý do tách `auth_key` và `KEK` (server không suy ra được khóa giải mã), lý do dùng `UK` (đổi mật khẩu chỉ cần bọc lại `UK`, không mã hóa lại ghi chú).
   - **Định dạng bọc khóa (`keywrap`)** (`crypto/include/crypto/keywrap.h`):
     - Kích thước 60 byte: `nonce(12) || ciphertext(32) || tag(16)` (nonce ngẫu nhiên mới mỗi lần bọc).
     - AAD = `"NoteShare/keywrap/v1" || 0x00 || nhan_muc_dich || 0x00 || object_id` với 4 nhãn: `"uk"`, `"x25519"`, `"nk"`, `"nk-e2e"` → ngăn tráo khóa bọc giữa các mục đích hoặc đối tượng khác nhau.
   - **Định dạng mã hóa ghi chú theo khối (`chunked`)** (`crypto/include/crypto/chunked.h`):
     - Header 17 byte: `"NOTE"(4) | version(1)=1 | chunk_size(4, ≤ 64 KiB) | nonce_prefix(8)`.
     - Mỗi khối: `ciphertext(≤ chunk_size) || tag(16)` (file rỗng vẫn có 1 khối cuối rỗng để xác thực).
     - Nonce khối `i` = `nonce_prefix(8) || i(4, big-endian)` (12 byte, không lặp, tối đa 2³² khối).
     - AAD khối `i` = `header(17) || i(4) || last_flag(1: 0x00/0x01)` → chống cắt bớt, đảo thứ tự, ghép khối từ file khác hoặc thêm khối giả.
   - **Kiến trúc CLI & quản lý phiên (`A3`)** (`docs/A3-cli.md`):
     - Khung lệnh `CLI11` (`info`, `register`, `login`, `whoami`, `logout`), cơ chế nạp địa chỉ server (`--server`, `LAB02_SERVER`), thư mục phiên (`LAB02_HOME` / `~/.lab02` / `%APPDATA%\lab02`).
     - Thứ tự nhập mật khẩu: biến môi trường `LAB02_PASSWORD` (phục vụ test/script) → terminal ẩn ký tự → stdin khi pipe; **không nhận mật khẩu qua tham số dòng lệnh**.
     - Thiết kế `session.json`: chỉ chứa JWT, `user_id`, `username`, salt/tham số KDF, `wrapped_uk`, `wrapped_private_key`; **không chứa mật khẩu, `MK`, `KEK`, `UK` hay khóa riêng rõ**; quyền file `0600` trên POSIX (tạo trước khi ghi token).
     - Kiểm tra khoảng tham số KDF server trả về (`validate_kdf_params`) chống tấn công hạ cấp (downgrade) hoặc DoS (treo client bằng `memory_kib` quá lớn).

2. **Chi tiết cài đặt & tối ưu (Chương 3)**
   - **Mã hóa/giải mã theo luồng (streaming) với khối 64 KiB**: không đọc toàn bộ file 50 MiB vào RAM; bộ đệm giữ cố định cỡ ~64 KiB (tiết kiệm >99% RAM đỉnh so với đọc cả file 50 MiB vào bộ nhớ). Overhead định dạng rất nhỏ: 17 byte header + 16 byte tag / 65.536 byte ≈ **0,024%** (khoảng 13 KB cho file 50 MiB — nêu rõ con số tính toán lý thuyết, hoặc đo thêm tốc độ mã hóa/giải mã thực tế nếu có).
   - **Quản lý vòng đời bộ nhớ nhạy cảm**: lớp `SecureBytes` và `SecretString` cấm sao chép ngầm (chỉ move, copy phải gọi `clone()`), tự xóa bằng `OPENSSL_cleanse` (không bị compiler tối ưu hóa loại bỏ) khi hủy hoặc gọi `wipe()` sớm.
   - **Xóa bản rõ chưa xác thực trong `aead_decrypt_raw`** khi `EVP_DecryptFinal_ex` báo sai Tag (`AuthFailed`).
   - **Tách riêng `header_bytes`, `seal`/`open` tự sinh nonce** để caller không bao giờ truyền trùng nonce thủ công.
   - **Cơ chế `new_object_id()` bỏ qua ký tự đầu `-`** (tránh xung đột parser CLI11 mà không làm giảm nhiều không gian ID 128 bit — chỉ lấy mẫu lại ~1/64 lần, giữ entropy xấp xỉ 127,98 bit).

3. **Thách thức và giải pháp (Chương 4)**
   - **C++17 chưa có `std::span`** → xây dựng `ByteView` nhẹ, không sở hữu vùng nhớ, thống nhất giao diện cho toàn bộ thư viện `crypto`.
   - **Ngăn tái sử dụng nonce và tấn công cắt/đảo khối trong AES-GCM** → thiết kế `nonce_prefix + counter` kết hợp AAD gồm `header`, `index` và `last_flag`, xem trước 1 byte (`peek`) để phát hiện khối cuối trong `encrypt_stream`/`decrypt_stream`.
   - **Các góp ý bảo mật từ đợt review `A0–B1`** (xem `docs/check A0 - B1.md`): xóa bộ đệm `out` khi `AuthFailed`; kiểm tra `public_key.size() == 32` trong `fingerprint`; phân biệt `in.bad()` (lỗi đọc đĩa) với EOF trong `chunked`; kiểm tra trần `INT_MAX` trước khi ép kiểu cho `RAND_bytes`.
   - **Lỗi ID bắt đầu bằng dấu `-` trên CLI11** (`fix-object-id-leading-dash`) → sửa sinh ID mới và giữ tương thích ngược với ID cũ (thêm `--` trước ID).
   - **Lưu ý chưa chuẩn hóa Unicode mật khẩu** (NFC/NFKC) giữa các hệ điều hành → ghi nhận rõ giới hạn và test mô tả.
   - **Tránh lộ thông tin nhạy cảm ở `session.json` & kiểm soát lỗi nhập mật khẩu trên terminal**.

4. **Kiểm thử (Chương 5)** — phụ trách **81 test case** hiện có:
   - `test/crypto/test_primitives.cpp` (**25 case**): CSPRNG (gồm size bất thường), SHA-256, `constant_time_equal`, HKDF (**RFC 5869** TC1 & TC3, tách nhãn `"auth"`/`"kek"`), Argon2id (định tính, tham số thật, multi-lane), AES-256-GCM (**NIST** TC13 & TC15, phát hiện sửa đổi), `seal`/`open`, X25519 (**RFC 7748**, chặn điểm bậc thấp, `fingerprint` bắt buộc 32 byte thô), Base64URL (**RFC 4648**), `SecureBytes` move.
   - `test/crypto/test_chunked.cpp` (**15 case**): header, kích thước biên, file lớn, ngẫu nhiên hóa mỗi file, sai khóa, cắt giữa/đầu khối, đảo thứ tự, ghép khối từ file khác, sửa từng byte, thêm khối giả, khớp buffer vs stream, lỗi đọc đĩa không bị hiểu nhầm là EOF.
   - `test/crypto/test_keywrap.cpp` (**6 case**): round-trip, nonce mới mỗi lần, ràng buộc purpose & `object_id`, sửa/hỏng dữ liệu, nhãn AAD cố định, minh họa luồng E2E.
   - `test/crypto/test_account.cpp` (**17 case**): `object_id` (unique, không bắt đầu bằng `-`, tương thích ID cũ), khoảng KDF, request không chứa bí mật rõ, đăng nhập khôi phục khóa, sai mật khẩu/tráo blob/đổi `user_id`, vòng đời `NK`, liên thông X25519, giới hạn Unicode.
   - `test/client/test_A3_session.cpp` (**11 case**): lưu/đọc `session.json`, quyền owner-only, phát hiện file hỏng, `LAB02_HOME`, không chứa khóa/mật khẩu rõ, parse JWT `exp`, hết hạn, rule username, `LAB02_PASSWORD`, `SecretString` wipe, `ApiClient` từ chối non-HTTP.
   - `test/client/test_A3_flow.cpp` (**7 case**): đăng ký/đăng nhập khôi phục khóa, sai mật khẩu vs user lạ giống hệt nhau, trùng username, kiểm tra phía client trước khi gọi mạng, dùng lại session, **chặn hạ cấp KDF**, từ chối response hỏng.

5. **Sơ đồ TV2 cần vẽ**
   - **Sơ đồ cây phân cấp khóa** (`password` → `MK` → `auth_key`/`KEK` → `UK` → `x25519_sk`/`NK`).
   - **Sơ đồ cấu trúc nhị phân**: (a) gói `wrap_key` 60 byte + cấu trúc AAD; (b) file `Chunked AES-256-GCM` (`Header 17B | Chunk 0 | ... | Chunk cuối` + `Nonce` + `AAD`).
   - **Lưu đồ quản lý phiên & mở khóa cục bộ (`A3`)**.

6. **Góp ý cho Chương 6**: chuẩn hóa Unicode mật khẩu (NFC/NFKC), chức năng đổi mật khẩu (bọc lại `UK`), kiểm thử `ReadConsoleW` trên Windows thật, hỗ trợ khôi phục mật khẩu/2FA.

---

## 4. TV3 — Ghi chú, Mã hóa tệp phía client & URL chia sẻ tạm thời (`C1`, `B3`, `C2`, `C3a`)

### Nội dung cần viết

1. **Thiết kế & kiến trúc (Chương 2)**
   - **API quản lý ghi chú (`C1`)** (dẫn chiếu `docs/C1-api.md`):
     - 6 endpoint CRUD: `POST /api/notes`, `PUT /api/notes/{id}/blob`, `GET /api/notes`, `GET /api/notes/{id}`, `GET /api/notes/{id}/blob`, `DELETE /api/notes/{id}`.
     - Quy tắc bảo mật: lấy `owner_id` từ JWT (client không gửi), trả **`404` thay vì `403`** cho ghi chú không thuộc sở hữu (tránh lộ sự tồn tại), giới hạn **51 MiB**, chỉ cho phép **upload blob đúng 1 lần**, xóa ghi chú xóa kèm `shares`, `e2e_msgs` và file blob trên đĩa.
     - Đường dẫn lưu file do server tự tạo từ `note_id` đã kiểm tra (không bao giờ dùng đường dẫn do client gửi).
     - Thiết kế nhận `Authenticator` từ bên ngoài để kiểm thử API độc lập với `A2`.
   - **Luồng mã hóa/giải mã tệp phía client (`B3`)**:
     - Upload: hỏi mật khẩu → mở `UK` → sinh `note_id` + `NK` ngẫu nhiên → mã hóa tên file gốc (`seal` bằng `NK` với AAD) → bọc `NK` bằng `UK` → `POST /api/notes` → mã hóa nội dung file bằng `encrypt_stream` (chunk 64 KiB) → `PUT /api/notes/{id}/blob`.
     - Download: lấy metadata + blob → mở `NK` bằng `UK` → giải mã tên file + nội dung bằng `decrypt_stream` ra **file tạm** → chỉ đổi tên sang file đích sau khi xác thực xong toàn bộ khối.
     - Kiểm soát an toàn tên file đích: từ chối đường dẫn (path traversal) và ký tự điều khiển trong tên file giải mã; `--force` cũng không ghi đè thư mục.
   - **Lệnh CLI quản lý ghi chú (`C1`, `B3`, `C2`, `C3a`)**: `list`, `upload`, `download`, `delete`, `share`, `open`, `revoke` (`docs/A3-cli.md`, `client/note_commands.cpp`).
   - **Chia sẻ qua URL tạm thời (`C2`)** (từ `docs/C1-api.md` & `docs/A3-cli.md`):
     - API `POST /api/notes/{id}/shares` (yêu cầu JWT & chủ sở hữu, `expires_in` từ `1 giây` đến `30 ngày`, `max_views = 0` nghĩa không giới hạn; server sinh `share_id` 128 bit).
     - API `GET /s/{share_id}` trả blob kèm header `X-Note-Id`, `X-Enc-Name` (**không chứa khóa**).
     - Cấu trúc URL: `http://host:port/s/{share_id}#{nk_base64url}` — phần fragment sau dấu `#` **không bao giờ được gửi lên server** (giữ tính bí mật trước server không đáng tin).
     - Quy tắc mã lỗi: `404` khi share không tồn tại/đã hủy/đã bị `C3b` dọn/thiếu blob; `410` khi hết hạn hoặc hết lượt xem; `401` khi link yêu cầu đăng nhập nhưng thiếu token hợp lệ; `415` khi tạo share với `Content-Type` không phải JSON.
   - **Hủy link và yêu cầu đăng nhập (`C3a`, đã merge)**: `DELETE /api/shares/{share_id}` (cần JWT, chỉ chủ ghi chú; hủy lại link đã hủy vẫn trả `204`, người khác nhận `404`) và lệnh `revoke <share_id>`; cờ `--require-auth` khi tạo link (tài khoản nào đã đăng nhập và có link đều mở được). Link đã hủy/hết hạn/hết lượt được báo `404`/`410` trước khi xét đăng nhập; lần bị chặn `401` không mất lượt. Lệnh `open` chỉ gửi token khi địa chỉ server trong link trùng địa chỉ đã đăng nhập.

2. **Chi tiết cài đặt & tối ưu (Chương 3)**
   - **Giao thức tạo ghi chú 2 pha** (`pending_blob` với `size_bytes = -1`): tách metadata JSON khỏi blob nhị phân; ghi chú đang chờ không xuất hiện ở `list`/`get`/`download`; nếu `PUT` blob lỗi, client tự gọi xóa bản ghi pending để tránh rác (không dùng lại `note_id`).
   - **Cập nhật nguyên tử `used_views` chống race condition** (`server/notes_api.cpp`): kiểm tra điều kiện share → đọc blob đầy đủ → rồi mới chạy câu SQL `UPDATE` có điều kiện (`revoked = 0`, chưa hết hạn, `max_views = 0` hoặc `used_views < max_views`). Nhờ đó vừa không vượt giới hạn lượt khi nhiều request đồng thời, vừa **không trừ lượt nếu blob thiếu/hỏng**.
   - **Giải mã vào file tạm trước khi lưu đích**: tránh để lại dữ liệu rác/chưa xác thực nếu Tag sai hoặc kết nối đứt giữa chừng.
   - **Xử lý đúng quy tắc đếm lượt với khóa sai**: server trả `200` blob thành công vẫn tính 1 lượt (ngay cả khi người mở truyền sai `#nk` ở client — sai khóa không hoàn lượt, tránh tấn công dò không giới hạn).

3. **Thách thức và giải pháp (Chương 4)**
   - **Tách riêng JSON metadata và payload file lớn 50 MiB** (xử lý `Content-Type`, mã lỗi `415`/`413`/`400`, dọn bản ghi `pending_blob`).
   - **Race condition & công bằng khi đếm `max_views`** giữa kiểm tra trạng thái, đọc đĩa và tăng bộ đếm → giải quyết bằng đọc đầy đủ trước khi `UPDATE` có điều kiện trên SQLite.
   - **Bảo mật URL chia sẻ không lộ `NK` cho server** → đặt `NK` sau fragment `#` và tách fragment ngay tại client (`notes_client.cpp`) trước khi gọi HTTP.
   - **An toàn đường dẫn khi mở link hoặc tải file không chỉ định `-o`** (tên file có thể chứa `../`, trỏ vào thư mục, hoặc ghi đè file đang có) → kiểm tra path, từ chối thư mục kể cả với `--force`.
   - **Xử lý `ID` bắt đầu bằng `-`** trong CLI (tài liệu hướng dẫn `--` trong `docs/A3-cli.md`).

4. **Kiểm thử (Chương 5)** — phụ trách **18 test case** hiện có (đã gồm test `C3a`):
   - `test/server/test_C1_API.cpp` (**6 case**): CRUD theo chủ sở hữu, từ chối request lỗi/trùng/chưa đăng nhập, giới hạn blob & chỉ upload 1 lần, vòng đời share `C2` & giới hạn `max_views`, blob thiếu không trừ lượt, tạo share sai `Content-Type` trả `415`.
   - `test/client/test_B3_flow.cpp` (**5 case**): round-trip & server không thấy plaintext, sai khóa/sửa dữ liệu/ghi đè, `--force` không ghi đè thư mục, link `--require-auth` & `revoke` (`C3a`), từ chối tên file chứa đường dẫn.
   - `test/client/test_C1_CLI.cpp` (**7 case**): xóa bản ghi pending khi `PUT` bị từ chối, chặn ID sai trước khi gửi, từ chối URL share hỏng, tạo URL & mở share giải mã đúng, từ chối thư mục trước khi gọi mạng, mở link không `-o` dùng thư mục hiện tại & khôi phục tên gốc.

5. **Sơ đồ TV3 cần vẽ**
   - **Sequence diagram: Upload & Download ghi chú** (2 pha `POST /api/notes` → `PUT /blob`, client mã hóa stream & giải mã qua file tạm).
   - **Sequence diagram: Tạo & Mở URL chia sẻ tạm thời** (nhấn mạnh `#nk` chỉ nằm ở client, server chỉ nhận `GET /s/{share_id}`, bước kiểm tra + đọc blob + `UPDATE` nguyên tử `used_views`).

6. **Góp ý cho Chương 6**: chia sẻ cho danh sách người dùng cụ thể, phân trang `list`, hỗ trợ resumable upload cho file rất lớn.

---

## 5. TV4 — Mã hóa đầu-cuối, Tích hợp, Kiểm thử tổng & Ghép báo cáo (`D1`, `D2`, `C3b`, `T`, `R`)

### Nội dung cần viết

1. **Tổng quan ứng dụng (Chương 1 — chủ trì)**
   - Mục tiêu bài toán và **mô hình đe dọa** (từ `docs/G0-thiet-ke.md`).
   - **Hướng dẫn cài đặt, build và chạy chương trình** từ bản clone/ZIP sạch (CMake preset, `vcpkg`, thiết lập biến môi trường, chạy `server` và các lệnh `client`).
   - Bảng tổng hợp toàn bộ chức năng cơ bản (đối chiếu 1–1 với mục 1.1 PDF) và tính năng nâng cao.
   - Lưu ý kiểm tra lại **`README.md`** trong `project_02_source` (đã có hướng dẫn build/chạy) để người chấm chạy được ngay.

2. **Thiết kế & kiến trúc (`D1`, `D2`, `C3b`) (Chương 2)**
   - **Giao thức mã hóa đầu-cuối `D1`** (`crypto/include/crypto/e2e.h`, `docs/G0-chot-quyet-dinh-v2.md`):
     - Ephemeral-Static `X25519` (RFC 7748) + `HKDF-SHA256` (RFC 5869) + `KeyWrap`:
       - Người gửi sinh cặp khóa tạm mới `(eph_sk, eph_pk)` cho **mỗi lần gửi** (mỗi gói một khóa phiên duy nhất).
       - `ss = X25519(eph_sk, recipient_pk)` (tự chặn điểm bậc thấp / kết quả toàn 0).
       - `salt = eph_pk(32) || recipient_pk(32)` (64 byte), `info = "NoteShare/e2e/v1"` (16 byte ASCII) → `session_key` (32 byte).
       - Bọc `NK` bằng `wrap_key(session_key, nk, KeyPurpose::NoteKeyE2E, msg_id)` → `wrapped_nk` (60 byte).
       - **Hủy khóa sau khi sử dụng**: gọi `SecureBytes::wipe()` ngay lên `eph_sk`, `ss`, `session_key` ở người gửi; và `ss`, `session_key` ở người nhận.
     - Định dạng truyền tải `E2eWirePackage`: `msg_id` (22 ký tự), `eph_pk` (43 ký tự), `wrapped_nk` (80 ký tự) — base64url chính tắc.
     - Đánh giá phạm vi bảo vệ & **giới hạn đã biết**: khóa tạm không gắn danh tính người gửi (chưa có chữ ký số), server có thể sửa `sender_id` mà người nhận không phát hiện; nhưng `msg_id` gắn trong AAD và tráo `note_id` sẽ fail GCM Tag khi giải mã blob.
   - **API & CLI E2E (`D2`)** (`docs/D2-api.md`, `docs/D2-cli.md`):
     - 4 endpoint yêu cầu JWT: `GET /api/users/{username}/public-key`, `POST /api/e2e/send`, `GET /api/e2e/inbox`, `GET /api/e2e/inbox/{msg_id}/blob` (server **không** trả sẵn fingerprint — client tự tính SHA-256 cục bộ).
     - Quy tắc phân quyền: người khác truy cập thư trả `404` (không trả `403`); tách riêng khỏi kiểm tra chủ sở hữu của `C1`; xóa ghi chú qua `C1` tự xóa `e2e_msgs` qua `ON DELETE CASCADE`.
     - 5 lệnh CLI: `fingerprint`, `fingerprint <tên>`, `send`, `inbox [--ids-only]`, `receive`.
     - **Cơ chế tin khóa công khai & chống MITM** (`known_keys.json`, mô hình TOFU + pinning + đối chiếu ngoài băng): xử lý 3 trường hợp (`--fingerprint` khớp; đã xác nhận trước đó — khóa đổi thì **dừng cứng**, không cho gõ `y`; lần đầu — bắt buộc hỏi xác nhận, từ chối nếu stdin không phải terminal).
   - **Tự xóa dữ liệu hết hạn (`C3b`, đã merge)** (`docs/C3b-cleanup.md`): luồng nền dọn một lần khi server khởi động rồi lặp lại theo chu kỳ, xóa khỏi bảng `shares` các link có `expires_at + CLEANUP_GRACE_SEC <= hiện tại`. Cấu hình: `CLEANUP_INTERVAL_SEC` (mặc định 60 giây), `CLEANUP_GRACE_SEC` (mặc định 24 giờ). Không xóa ghi chú, blob hay thư E2E. Việc chặn link hết hạn (`410`) không phụ thuộc luồng này; link đã bị dọn trả `404`.

3. **Chi tiết cài đặt & tối ưu (Chương 3)**
   - **Không tải lên/mã hóa lại blob khi chia sẻ E2E**: thay vì mã hóa lại file tới 50 MiB cho từng người nhận, người gửi chỉ bọc lại `NK` (32 byte → gói 60 byte base64url = 80 ký tự + `eph_pk` 43 ký tự + `msg_id` 22 ký tự), giảm gần như 100% chi phí lưu trữ và băng thông gửi (so sánh với nhân bản file 50 MiB).
   - **Gom `nonce` vào `wrapped_nk`** (loại bỏ cột `nonce` dư trong `e2e_msgs`).
   - **Định dạng so sánh fingerprint chịu lỗi nhập tay** (`verify_fingerprint`): so sánh hằng thời gian `SHA-256(public_key)`, chấp nhận chữ hoa/thường và dấu phân nhóm (` `, `:`, `-`).
   - **Giải mã an toàn cho phía người nhận**: ghi ra file tạm chỉ đổi tên khi toàn bộ chunk hợp lệ; từ chối tên file người gửi chứa path traversal/ký tự điều khiển; chế độ `inbox --ids-only` không hỏi mật khẩu.
   - **Phân biệt lỗi DB (`500`) với dữ liệu không tồn tại (`404`)** ở cả 4 route E2E để client không hiểu nhầm là thư đã bị xóa.

4. **Thách thức và giải pháp (Chương 4)**
   - **Phát hiện sớm các lệch giao diện giữa `A0`, `B1` và `G0`** (tài liệu `docs/check A0 - B1.md` → chốt `docs/G0-chot-quyet-dinh-v2.md`): `object_id` do client sinh, bỏ cột `nonce` rời, chốt hằng `kE2eHkdfInfo = "NoteShare/e2e/v1"`, bổ sung endpoint tải blob cho người nhận để không sửa chéo module `C1`.
   - **Chống tấn công MITM khi server không đáng tin**: bắt buộc client tự tính SHA-256 fingerprint và lưu `known_keys.json` (tệp hỏng thì báo lỗi cứng, không coi như lần đầu).
   - **Tách rõ lỗi phía người gọi (`InvalidArgument`) và dữ liệu độc hại từ server (`MalformedData`)** trong `e2e_open_note_key`.
   - **Hạn chế về xác thực người gửi** trong Ephemeral-Static X25519 (đã công khai rõ trong thiết kế và hiển thị cảnh báo ở lệnh `inbox`).

5. **Kiểm thử (Chương 5 — chủ trì tổng hợp)**
   - Phần test riêng của TV4 (**51 test case** hiện có):
     - `test/crypto/test_e2e.cpp` (**10 case**): hằng số giao thức, `msg_id`, tương thích RFC 7748 + HKDF, round-trip toàn luồng, mỗi lần chia sẻ một khóa phiên mới, chặn bên thứ 3/gói bị sửa, tách `InvalidArgument` vs `MalformedData`, wire format, `verify_fingerprint` & phát hiện MITM.
     - `test/server/test_D2.cpp` (**7 case**): tra khóa & tự kiểm tra fingerprint, vòng đời E2E + cascade delete, chặn IDOR/pending note/người nhận lạ/trùng `msg_id`, kiểm tra JWT/media type/payload, lỗi DB trả `500`, sắp xếp mới nhất trước & chặn blob hỏng, tích hợp end-to-end với JWT thật của `A2`.
     - `test/client/test_D2_CLI.cpp` (**8 case**): round-trip send/inbox/receive, từ chối người nhận lạ/ghi chú người khác, TOFU lần đầu & ghi nhớ, phát hiện khóa công khai bị tráo, `known_keys.json` hỏng không coi như lần đầu, gói/blob bị sửa không để lại file đích, người gửi không chọn được đường dẫn lưu, chặn response độc hại từ server.
     - `test/server/test_C3b.cpp` (**7 case**): chỉ xóa link quá thời gian giữ thêm, link hủy/hết lượt xóa theo hạn của chính nó, không đụng ghi chú/blob/thư E2E, lỗi DB, dọn khi khởi động & theo chu kỳ, dừng ngay, `410` rồi `404`.
     - `test/e2e/test_e2e_app.cpp` (**19 case**, công việc `T`): chạy tệp thực thi `server` và `client` thật, chia 4 nhóm theo mục 2.1 PDF — xác thực (4), mã hóa (5), giới hạn truy cập (6), đầu-cuối (4); xem `docs/T-kiem-thu.md`.
   - **Nhiệm vụ tổng hợp toàn nhóm**:
     - Chạy lại `ctest` trên bản code đóng băng cuối cùng (không dùng lại `LastTest.log` của các lần build cũ).
     - Lập bảng tổng kết số lượng test & trạng thái Pass/Fail (hiện tại repo có **18 file test, 168 test case**: 3 toolchain + 15 TV1 + 81 TV2 + 18 TV3 + 51 TV4; trên Windows chạy **167** vì `SessionStore.FileIsOwnerOnly` chỉ biên dịch trên POSIX).
     - Đính kèm kết quả chạy mẫu/ảnh chụp màn hình ngắn (nếu muốn trực quan).

6. **Sơ đồ TV4 cần vẽ**
   - **Sequence diagram: Chia sẻ đầu-cuối (E2E)** (Alice ↔ Server ↔ Bob, gồm lấy khóa công khai, đối chiếu fingerprint ngoài băng, sinh `eph_sk`/`eph_pk`, HKDF, `wrap_key`, `wipe`, Bob nhận và giải mã).
   - **Lưu đồ quy tắc tin khóa công khai (`known_keys.json`)** (3 nhánh: `--fingerprint` / đã ghim / lần đầu).

7. **Ghép báo cáo, Chương 6 & đóng gói nộp bài (`R`)**
   - Ghép và biên tập thống nhất giọng văn, thuật ngữ, mục lục, đánh số hình/bảng/tài liệu tham khảo (kể cả OWASP Secure Coding Practices, NIST SP 800-38D, RFC 5869, RFC 7748, RFC 9106, RFC 4648).
   - Soát lại toàn bộ PDF để chắc chắn **không lọt đoạn mã nguồn nào**.
   - Tổng hợp Chương 6 (TLS, chữ ký xác thực người gửi E2E, thu hồi JWT, chuẩn hóa Unicode mật khẩu, đổi mật khẩu qua `UK`, xóa từng thư hộp thư E2E, đặt thời hạn cho ghi chú, CI/GUI/fuzzing).
   - Kiểm tra build sạch từ bản clone mới, kiểm tra lại `README.md`, đóng gói `<MSSV1-MSSV2-MSSV3-MSSV4>.zip` đúng cấu trúc: `project_02_source/`, `project_02_report/`, `project_02_test/`.

---

## 6. Danh sách kiểm tra trước khi chốt bản báo cáo cuối

- [x] Trạng thái cuối của **`C3a` (`revoke`, `--require-auth`)** và **`C3b` (tự động xóa dữ liệu hết hạn)**: đã merge vào `main` và pass test.
- [x] Cập nhật `README.md` với hướng dẫn build/chạy nhanh.
- [ ] Chạy lại toàn bộ `ctest` trên commit cuối cùng và cập nhật số lượng test thực tế vào Chương 5.
- [ ] (Khuyến khích) Đo nhanh 1–2 số liệu thực tế cho Chương 3: thời gian/bộ nhớ mã hóa file lớn (vd. 10 MiB / 50 MiB) và so sánh dung lượng gói E2E (145 ký tự base64url của `msg_id` + `eph_pk` + `wrapped_nk`) với nhân bản file gốc.
- [ ] Rà soát PDF cuối: **không có đoạn code**, đủ tên + phiên bản thư viện/compiler, đủ sơ đồ kiến trúc & luồng, đủ 4 nhóm kiểm thử theo PDF mục 2.1.
- [ ] Đóng gói đúng tên `<MSSV1-MSSV2-MSSV3-MSSV4>.zip` và giải nén thử trên thư mục sạch để xác nhận biên dịch & chạy được.
