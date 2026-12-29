# Cấu trúc báo cáo Lab02 — Ứng dụng chia sẻ ghi chú bảo mật

Đề cương chuẩn bám sát mục **2.2 Báo cáo** và **2.3 Các quy định khác** trong đề bài PDF, đối chiếu với thiết kế và mã nguồn hiện tại của repo (tính đến commit `46b7c66`).

> **Quy tắc bắt buộc khi viết:**
> - **Không chèn mã nguồn** vào báo cáo (chỉ dùng văn xuôi, bảng, ký hiệu công thức, sơ đồ).
> - Ghi đầy đủ **tên và phiên bản** của trình biên dịch, công cụ và mọi thư viện; đánh giá thư viện có **đạt chuẩn / được khuyến khích** trong thực tế hay không và lưu ý cách dùng đúng.
> - Chỉ mô tả là *"đã triển khai"* đối với các tính năng đã merge vào `main` và vượt qua kiểm thử.
> - Tài liệu phân công từng thành viên viết mục nào: xem [huong-dan-viet-bao-cao.md](huong-dan-viet-bao-cao.md).

---

## Trang bìa & Mục lục
- Tên đồ án, môn học (Nhập môn mã hóa mật mã — Bộ môn Công nghệ Tri thức), giảng viên hướng dẫn.
- Danh sách nhóm (tối đa 4 thành viên, MSSV sắp xếp theo thứ tự danh sách lớp) và bảng phân công ngắn gọn.
- Mục lục, danh mục hình ảnh/sơ đồ, danh mục bảng, danh mục từ viết tắt (`MK`, `KEK`, `UK`, `NK`, `AAD`, `AEAD`, `KDF`, `JWT`, `E2EE`, `MITM`, `TOFU`).

---

## Chương 1. Tổng quan ứng dụng
1.1. **Mục tiêu đề tài**
   - Xây dựng nền tảng chia sẻ ghi chú bảo mật có kiểm soát thời gian truy cập.
1.2. **Mô hình đe dọa (Threat Model)**
   - Giả định server không đáng tin (honest-but-curious hoặc có thể bị chiếm quyền).
   - Các dữ liệu server tuyệt đối không được thấy: mật khẩu, `NK`, tên tệp gốc, nội dung gốc.
1.3. **Các chức năng đã triển khai**
   - Đối chiếu 4 nhóm chức năng cơ bản của PDF mục 1.1: xác thực người dùng, mã hóa/giải mã ở client, giao diện điều khiển CLI, giới hạn thời gian truy cập.
   - Chia sẻ đầu-cuối (E2EE) và đối chiếu fingerprint.
   - Các tính năng nâng cao (mã hóa theo khối hỗ trợ file lớn đến 50 MiB, mã hóa tên tệp, phân cấp khóa có `UK`, salt giả/Argon2id giả chống dò username, ghim fingerprint `known_keys.json`, giới hạn lượt mở và yêu cầu đăng nhập khi mở link, tự xóa link hết hạn).
1.4. **Hướng dẫn cài đặt, biên dịch và chạy chương trình**
   - Yêu cầu môi trường, build qua CMake preset & `vcpkg` manifest mode.
   - Biến môi trường bắt buộc phía server (`SERVER_PEPPER`, `JWT_SECRET` ≥ 32 byte) và tùy chọn (`SERVER_HOST`, `SERVER_PORT`, `DB_PATH`, `BLOB_DIR`, `CLEANUP_INTERVAL_SEC`, `CLEANUP_GRACE_SEC`; phía client: `LAB02_SERVER`, `LAB02_HOME`, `LAB02_PASSWORD`).
   - Bảng tóm tắt toàn bộ lệnh CLI (`info`, `register`, `login`, `whoami`, `logout`, `list`, `upload`, `download`, `delete`, `share`, `open`, `revoke`, `fingerprint`, `send`, `inbox`, `receive`).

---

## Chương 2. Thiết kế và kiến trúc
2.1. **Kiến trúc tổng thể hệ thống**
   - Phân tách 3 thành phần `client`, `crypto`, `server` và `test`; ranh giới tin cậy (không để header OpenSSL lọt ra khỏi `crypto/include/crypto/`).
   - *(Kèm **Hình 1**: Sơ đồ kiến trúc tổng thể).*
2.2. **Công cụ, thư viện và đánh giá đạt chuẩn**
   - Bảng tên & phiên bản đầy đủ: Windows x64, MSVC `19.44.35225` (project) / `19.44.35207` (vcpkg), C++17, CMake `4.5.2`, vcpkg baseline `27c5bb0a5135fc82649f2634cf0488342fd3b058`.
   - Thư viện: `OpenSSL 3.5.10`, `cpp-httplib 0.71.0` (`brotli 1.2.1`), `SQLite3 3.55.0`, `jwt-cpp 0.7.3`, `CLI11 2.7.2`, `nlohmann-json 3.12.0`, `GoogleTest 1.18.0`.
   - Đánh giá từng thư viện/thuật toán theo tiêu chuẩn (NIST SP 800-38D, RFC 9106, RFC 5869, RFC 7748, RFC 4648) và lưu ý cấu hình/cách dùng an toàn (ví dụ: OpenSSL ≥ 3.2 cho Argon2id, AES-256-GCM thay vì CBC/ECB, prepared statements, JWT secret từ env).
2.3. **Thiết kế mật mã phía client (`B1`, `B2`)**
   - Giao diện thư viện `crypto` (`ByteView`, `Bytes`, `SecureBytes`, `crypto::Error`).
   - Cây phân cấp khóa: `password` → `Argon2id(64 MiB, t=3, p=1)` → `MK` → `HKDF("auth")` (`auth_key`) & `HKDF("kek")` (`KEK`) → bọc `UK` → bọc khóa riêng `X25519` và từng `NK`.
   - Định dạng bọc khóa (`keywrap` 60 byte: `nonce(12) || ct(32) || tag(16)`) và cấu trúc `AAD` gắn `purpose` (`uk`, `x25519`, `nk`, `nk-e2e`) + `object_id`.
   - Định dạng mã hóa ghi chú theo khối (`Chunked AES-256-GCM`): header 17 byte, khối ≤ `64 KiB`, `nonce = nonce_prefix || index`, `AAD = header || index || last_flag`.
   - *(Kèm **Hình 2**: Sơ đồ cây phân cấp khóa; **Hình 3**: Sơ đồ định dạng gói `keywrap` và `Chunked AES-256-GCM`).*
2.4. **Thiết kế xác thực người dùng và quản lý phiên (`A2`, `A3`)**
   - Luồng đăng ký / đăng nhập, endpoint `/api/auth/salt`, `/api/auth/register`, `/api/auth/login`.
   - Băm lại `auth_key` phía server bằng Argon2id (`19 MiB, t=2, p=1`) + `server_salt` + `SERVER_PEPPER`; cơ chế salt giả từ `HKDF(pepper, "NoteShare/fake-salt/v1\0" || username)`.
   - JWT HS256 (hiệu lực 1 giờ, `sub`, `iat`, `exp`, `jti`) và middleware 2 chế độ (`required = true/false`).
   - Thiết kế CLI (`CLI11`), quy tắc nhập mật khẩu (ẩn ký tự, không qua CLI args) và cấu trúc `session.json` (không chứa khóa rõ, quyền `0600` trên POSIX).
   - *(Kèm **Hình 4**: Sequence diagram Đăng ký & Đăng nhập).*
2.5. **Thiết kế cơ sở dữ liệu và API (`A1`, `C1`, `C2`, `D2`)**
   - Lược đồ 4 bảng SQLite (`users`, `notes`, `shares`, `e2e_msgs`), khóa chính `TEXT` 22 ký tự, `PRAGMA foreign_keys = ON`, lưu blob nhị phân trên đĩa.
   - Bảng tổng hợp toàn bộ API endpoint, phương thức, yêu cầu JWT và mã lỗi HTTP (`400`, `401`, `404` thay `403`, `409`, `410`, `413`, `415`, `500`).
   - *(Kèm **Hình 5**: Sơ đồ ERD cơ sở dữ liệu).*
2.6. **Thiết kế quản lý ghi chú và URL chia sẻ tạm thời (`C1`, `B3`, `C2`, `C3a`, `C3b`)**
   - Giao thức tạo ghi chú 2 pha (`POST /api/notes` → `PUT /api/notes/{id}/blob`) và tải/giải mã qua tệp tạm.
   - Cấu trúc URL tạm thời `http://host:port/s/{share_id}#{nk_base64url}` (fragment `#nk` không gửi lên server).
   - Kiểm soát thời hạn (`expires_in` 1s..30 ngày), giới hạn lượt (`max_views`), mã lỗi `401`/`404`/`410`.
   - Hủy link (`revoke`, `DELETE /api/shares/{share_id}`) và link yêu cầu đăng nhập (`--require-auth`) (`C3a`); luồng nền tự xóa link hết hạn (`C3b`) — đều đã merge.
   - *(Kèm **Hình 6**: Sequence diagram Upload & Download; **Hình 7**: Sequence diagram Tạo & Mở URL chia sẻ tạm thời).*
2.7. **Thiết kế mã hóa đầu-cuối (`D1`, `D2`)**
   - Giao thức Ephemeral-Static `X25519` + `HKDF-SHA256` (`salt = eph_pk || recipient_pk`, `info = "NoteShare/e2e/v1"`) + `wrap_key` (gắn `msg_id` trong AAD).
   - Quy tắc hủy ngay `eph_sk`, `ss`, `session_key` sau khi dùng.
   - Định dạng truyền tải `E2eWirePackage` (base64url chính tắc) và 4 API E2E.
   - Quy tắc tin khóa công khai & chống MITM bằng đối chiếu `SHA-256` fingerprint + `known_keys.json`.
   - *(Kèm **Hình 8**: Sequence diagram Chia sẻ đầu-cuối E2E; **Hình 9**: Lưu đồ kiểm tra & ghim fingerprint).*

---

## Chương 3. Chi tiết cài đặt (Kỹ thuật & Tối ưu)
Trình bày mỗi kỹ thuật theo khung: **Vấn đề → Cách làm → Lý do & kết quả thực tiễn (có số liệu nếu đo/tính được)**.
- **Mã hóa/giải mã theo luồng (`64 KiB` chunk)**: tiết kiệm RAM đỉnh (không nạp toàn bộ file 50 MiB), overhead định dạng nhỏ (~0,024%, ~13 KB trên 50 MiB).
- **Chia sẻ E2E không upload/mã hóa lại blob**: chỉ bọc lại `NK` (gói `msg_id` + `eph_pk` + `wrapped_nk` = 145 ký tự base64url thay vì nhân bản file gốc tối đa 50 MiB).
- **Gộp `nonce` vào `wrapped_nk` (60 byte)** trong `e2e_msgs`, đồng nhất mọi loại khóa bọc.
- **Quản lý vòng đời bộ nhớ nhạy cảm**: `SecureBytes`/`SecretString` cấm copy ngầm, xóa bằng `OPENSSL_cleanse`; xóa bản rõ chưa xác thực khi `EVP_DecryptFinal_ex` fail; giải mã ra file tạm trước khi đổi tên sang đích.
- **Tạo ghi chú 2 pha (`pending_blob`, `size_bytes = -1`)**: tách JSON/binary, tự dọn pending khi `PUT` lỗi.
- **Cập nhật nguyên tử `used_views` + SQLite `WAL`**: đọc đầy đủ blob trước khi chạy câu `UPDATE` có điều kiện duy nhất chống race condition và không trừ lượt khi blob lỗi.
- **Chuyển ID base64url → hex thường 32 ký tự** làm tên file blob an toàn trên Windows NTFS.
- **Chống dò username & tấn công thời gian**: salt giả từ HKDF, vẫn chạy Argon2id khi user không tồn tại, `constant_time_equal`.
- **Tránh dấu `-` ở đầu `new_object_id()`** (an toàn cho parser CLI11, chỉ lấy mẫu lại ~1/64 lần, giữ ~127,98 bit entropy).
- **Phân biệt lỗi DB (`500`) với dữ liệu không tồn tại (`404`)** ở các route E2E.

---

## Chương 4. Thách thức và giải pháp
- **Đảm bảo OpenSSL hỗ trợ Argon2id (`≥ 3.2`)** trên cả 4 máy → ghim vcpkg baseline (`OpenSSL 3.5.10`) + test `Toolchain.*`.
- **Sự cố build vcpkg trên Windows** (lỗi SSL `curl 60` do proxy/diệt virus, dung lượng đĩa, `VCPKG_ROOT`).
- **Xung đột thứ tự sinh `object_id` với AAD của `wrap_key`** → chuyển `user_id`/`note_id`/`msg_id` sang 128-bit base64url do client sinh; giữ `share_id` do server sinh.
- **Đồng bộ giao thức giữa các thành viên (`check A0 - B1` → `G0 v2`)**: bỏ cột `nonce` rời, chốt `kE2eHkdfInfo = "NoteShare/e2e/v1"`, tách endpoint `GET /api/e2e/inbox/{msg_id}/blob` khỏi `C1`.
- **Các lỗi bảo mật/biên phát hiện khi review**: xóa bộ đệm `out` khi `AuthFailed`, kiểm tra 32 byte thô ở `fingerprint`, phân biệt `in.bad()` với EOF trong stream, chặn `> INT_MAX` ở `RAND_bytes`, chặn hạ cấp tham số KDF từ server.
- **ID bắt đầu bằng `-` bị CLI11 hiểu nhầm thành option** → sửa hàm sinh ID mới + hỗ trợ tương thích ngược qua `--`.
- **An toàn đường dẫn tệp đầu ra** (path traversal, thư mục kể cả với `--force`) và **race condition khi đếm lượt `max_views`**.
- **Xử lý `C++17` chưa có `std::span`** (`ByteView`) và **chống MITM** khi server tráo khóa công khai (`known_keys.json`).

---

## Chương 5. Kiểm thử
5.1. **Phương pháp và công cụ kiểm thử**
   - `GoogleTest 1.18.0` chạy qua `CTest`.
   - Các lớp kiểm thử: vector chuẩn (NIST AES-GCM, RFC 5869 HKDF, RFC 7748 X25519, RFC 4648 Base64URL), unit test cô lập, HTTP integration test (`cpp-httplib` + SQLite tạm), kiểm thử luồng CLI/client.
5.2. **Danh mục kiểm thử theo 4 nhóm yêu cầu (PDF mục 2.1)**
   - Nền tảng / Toolchain (`test_toolchain.cpp` — 3 case).
   - **Xác thực** (`test_A1.cpp`, `test_A2.cpp`, `test_auth_http.cpp`, `test_A3_session.cpp`, `test_A3_flow.cpp` — 33 case).
   - **Mã hóa/giải mã** (`test_primitives.cpp`, `test_chunked.cpp`, `test_keywrap.cpp`, `test_account.cpp`, `test_B3_flow.cpp` — 68 case).
   - **Giới hạn truy cập & ghi chú** (`test_C1_API.cpp`, `test_C1_CLI.cpp`, `test_C3b.cpp` — 20 case).
   - **Mã hóa đầu-cuối** (`test_e2e.cpp`, `test_D2.cpp`, `test_D2_CLI.cpp` — 25 case).
   - **Kiểm thử đầu-cuối cả 4 nhóm** (`test_e2e_app.cpp` — 19 case, chạy `server`/`client` thật).
5.3. **Kết quả kiểm thử**
   - Bảng tổng hợp Pass/Fail trên bản đóng băng cuối (hiện tại repo có **18 file, 168 test case**, trên Windows chạy 167 — cần chạy lại `ctest` mới nhất trước khi chốt PDF).
   - Kết quả chạy kịch bản thực tế / ảnh chụp màn hình CLI (nếu có).

---

## Chương 6. Cải tiến tương lai và giới hạn đã biết
- **Bảo mật tầng truyền tải:** bổ sung TLS/HTTPS (hiện chỉ an toàn trên localhost).
- **Xác thực người gửi trong E2E:** thêm chữ ký số (vd. Ed25519) hoặc DH tĩnh để chống server giả mạo `sender_id`.
- **Quản lý phiên & mật khẩu:** thu hồi JWT phía server (denylist/refresh token), chuẩn hóa Unicode mật khẩu (NFC/NFKC), chức năng đổi mật khẩu (tận dụng `UK`), chống dò username ở `/api/auth/register`.
- **Chức năng còn mở rộng:** đặt thời hạn cho ghi chú; xóa từng thư trong hộp thư E2E; phân trang `list`; giao diện GUI/Web; resumable upload.
- **Kiểm thử & vận hành:** kiểm thử `ReadConsoleW` trên Windows thật, fuzzing định dạng nhị phân, CI đa nền tảng (Linux/macOS/Windows), xoay vòng `SERVER_PEPPER`.

---

## Tài liệu tham khảo
- OWASP Secure Coding Practices, Understanding Authentication.
- NIST SP 800-38D (AES-GCM), RFC 9106 (Argon2), RFC 5869 (HKDF), RFC 7748 (X25519), RFC 4648 (Base64URL), RFC 7519 (JWT).
- Tài liệu thư viện chính thức: OpenSSL 3.5, SQLite3, cpp-httplib, jwt-cpp, CLI11, nlohmann-json, GoogleTest.

---

## Phụ lục: Cấu trúc gói bài nộp (PDF mục 2.3)

```text
<MSSV1-MSSV2-MSSV3-MSSV4>.zip
├── project_02_source/    (mã nguồn C++17, CMakeLists.txt, vcpkg.json, README.md)
├── project_02_report/    (báo cáo định dạng .pdf)
└── project_02_test/      (tập tin hỗ trợ kiểm thử)
```
