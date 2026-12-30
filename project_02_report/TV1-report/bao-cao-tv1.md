# Báo cáo Lab02 — Phần của TV1 (`A0`, `A1`, `A2`)

## Phạm vi báo cáo và căn cứ

Phần báo cáo này trình bày các nội dung TV1 phụ trách: nền tảng và kiến trúc server (`A0`), cơ sở dữ liệu và lớp kiểm tra dữ liệu (`A1`), xác thực người dùng và quản lý token phía server (`A2`). 

**Lưu ý khi xuất PDF:** các khối `mermaid` bên dưới dùng để **xuất thành hình ảnh** (PNG/SVG) rồi chèn vào báo cáo; không dán nguyên văn mã Mermaid hay bất kỳ đoạn mã nguồn nào vào PDF.
---

## Chương 2. Thiết kế và kiến trúc — phần TV1

### 2.1. Kiến trúc tổng thể và vai trò của server

Ứng dụng được chia thành các thành phần `client`, `crypto`, `server` và `test`. Client cung cấp giao diện dòng lệnh và thực hiện các thao tác mật mã phía người dùng. Thư viện `crypto` cung cấp các phép toán mật mã dùng chung. Server tiếp nhận request HTTP, xác thực người dùng, quản lý metadata trong SQLite và lưu blob mã hóa thành tệp riêng trên filesystem. Thư mục `test` chứa unit test, HTTP integration test và kiểm thử luồng ứng dụng.

Trong phạm vi TV1, server được tổ chức thành các module có trách nhiệm riêng:

| Module | Trách nhiệm |
|---|---|
| `main` | Đọc cấu hình môi trường, kiểm tra bí mật, khởi tạo database và HTTP server, đăng ký các route và middleware, khởi chạy tiến trình cleanup. |
| `db` | Mở kết nối SQLite, khởi tạo schema, bật foreign keys và WAL, quản lý truy cập kết nối, tạo đường dẫn blob an toàn. |
| `validation` | Kiểm tra Base64URL canonical, ID 16 byte, khóa bọc 60 byte và public key X25519 32 byte. |
| `auth` | Cung cấp API lấy salt, đăng ký, đăng nhập; băm lại `auth_key`; phát hành, xác minh JWT và kiểm tra request. |
| `notes_api` | Xử lý API ghi chú và link chia sẻ; sử dụng database và middleware xác thực do `main` kết nối. |
| `e2e_api` | Xử lý API gửi, nhận metadata và blob của thông điệp E2E. |
| `cleanup` | Chạy tác vụ nền dọn các link chia sẻ đã hết thời hạn theo cấu hình. |

`main` là điểm kết nối các module. Server khởi tạo một đối tượng `Database`, tạo HTTP server, đăng ký ba route xác thực, sau đó truyền hàm xác thực JWT cho API ghi chú và E2E. HTTP server được khởi tạo bằng `cpp-httplib` và trong cấu hình hiện tại lắng nghe theo `SERVER_HOST`/`SERVER_PORT`; giá trị mặc định là `127.0.0.1:8080`.

```mermaid
flowchart LR
    CLI[Client CLI] <-->|HTTP / JSON| HTTP[HTTP Server\ncpp-httplib]
    CLI <--> CRYPTO[Thư viện crypto\nphía client]
    HTTP --> AUTH[auth\nA2 + JWT middleware]
    HTTP --> VALID[validation]
    HTTP --> NOTES[notes_api]
    HTTP --> E2E[e2e_api]
    HTTP --> CLEAN[cleanup worker]
    AUTH --> DB[(SQLite database)]
    NOTES --> DB
    E2E --> DB
    CLEAN --> DB
    NOTES --> BLOBS[(Blob storage\nfilesystem)]
    E2E --> BLOBS
```

**Hình 1.** Kiến trúc tổng thể và các module server 

**Lưu ý**: Client và server trao đổi qua HTTP; dữ liệu ghi chú được mã hóa ở client trước khi lưu trên server. Server quản lý metadata và blob mã hóa, không cần lưu nội dung ghi chú ở dạng rõ.

### 2.2. Công cụ, trình biên dịch và thư viện

Các phiên bản dưới đây được lấy từ `docs/build.md` và cấu hình phụ thuộc `vcpkg.json` trong source dự án.

| Hạng mục | Phiên bản / cấu hình | 
|---|---|
| Hệ điều hành mục tiêu | Windows (x64) |
| Trình biên dịch build mã nguồn dự án | MSVC `19.44.35225` (Visual Studio 2022 17.14) |
| Trình biên dịch build thư viện qua vcpkg | MSVC `19.44.35207` |
| Chuẩn ngôn ngữ | C++17 |
| CMake | `4.5.2` |
| vcpkg baseline | `27c5bb0a5135fc82649f2634cf0488342fd3b058` |
| OpenSSL | `3.5.10` |
| cpp-httplib | `0.71.0` (kèm brotli `1.2.1`) |
| SQLite3 | `3.55.0` |
| jwt-cpp | `0.7.3` |
| CLI11 | `2.7.2` |
| nlohmann-json | `3.12.0` (port #2) |
| GoogleTest | `1.18.0` |

Trong phần server của TV1, các thư viện được sử dụng như sau:

- **cpp-httplib `0.71.0`:** cung cấp HTTP server, đăng ký route theo phương thức và đường dẫn, truy cập header/query/body của request và tạo response. Các route xác thực được đăng ký trong `AuthService`; `main` đăng ký các route còn lại và cấu hình giới hạn payload.
-> Đánh giá: Phù hợp đồ án và dịch vụ nội bộ; triển khai Internet cần bổ sung lớp bảo vệ HTTPS.

- **SQLite3 `3.55.0`:** lưu thông tin tài khoản, metadata ghi chú, link chia sẻ và thông điệp E2E. Dự án sử dụng prepared statement và bind parameter cho các truy vấn có dữ liệu đầu vào; bật foreign key và WAL khi mở kết nối. Việc sử dụng một kết nối được quản lý tập trung giúp các module dùng chung cấu hình SQLite.
-> Đánh giá: CSDL nhúng, phù hợp ứng dụng cần lưu trữ cục bộ và dịch vụ quy mô phù hợp.
- **jwt-cpp `0.7.3`:** được dùng để tạo và xác minh JWT theo thuật toán HS256. Các claim được sử dụng gồm `sub`, `iat`, `exp` và `jti`. Khóa ký lấy từ biến môi trường, không ghi cố định trong mã nguồn.
-> Đánh giá: Phù hợp quản lý token trong ứng dụng C++; cần kiểm tra chữ ký, thuật toán và thời hạn token.
- **nlohmann-json `3.12.0`:** phân tích JSON request và tạo JSON response. Các lỗi API được trả theo cấu trúc thống nhất gồm `error` và `message`.
-> Đánh giá: Thư viện phổ biến, phù hợp xử lý dữ liệu JSON trong C++.
- **OpenSSL `3.5.10`:** được sử dụng thông qua lớp `crypto` của dự án cho các thao tác mật mã, trong đó server sử dụng Argon2id và HKDF-SHA256. Tài liệu build của dự án yêu cầu OpenSSL từ phiên bản `3.2` để có hỗ trợ Argon2id; baseline vcpkg được ghim để các máy dùng cùng phiên bản thư viện.
-> Đánh giá: Thư viện mật mã phổ biến, phù hợp ứng dụng thực tế khi sử dụng đúng API và cấu hình.
- **GoogleTest `1.18.0`:** được dùng cho unit test và integration test. Các test được phát hiện và chạy thông qua CTest.
-> Đánh giá: Framework kiểm thử phổ biến, phù hợp kiểm thử phần mềm C++.

Các thư viện được chọn theo đúng vai trò đang được sử dụng trong source: thư viện HTTP xử lý giao tiếp; SQLite lưu metadata; jwt-cpp quản lý token; nlohmann-json xử lý dữ liệu JSON; OpenSSL cung cấp nền tảng mật mã. 

### 2.3. Thiết kế cơ sở dữ liệu (`A1`)

Server sử dụng SQLite với bốn bảng chính: `users`, `notes`, `shares` và `e2e_msgs`. Các ID đối tượng được lưu dưới dạng `TEXT`; ID canonical được mã hóa Base64URL không padding từ 16 byte, có độ dài 22 ký tự. Theo quyết định kiến trúc G0 v2, `user_id`, `note_id` và `msg_id` do client sinh; `share_id` do server sinh.

#### 2.3.1. Các bảng và quan hệ

| Bảng | Khóa chính | Các trường đáng chú ý | Quan hệ |
|---|---|---|---|
| `users` | `id` | `username`, `salt`, `kdf_m_kib`, `kdf_t`, `kdf_p`, `auth_hash`, `server_salt`, `server_kdf_m_kib`, `server_kdf_t`, `server_kdf_p`, `public_key`, `wrapped_uk`, `wrapped_private_key`, `created_at` | `username` có ràng buộc `UNIQUE`. |
| `notes` | `id` | `owner_id`, `enc_name`, `wrapped_nk`, `size_bytes`, `blob_path`, `created_at` | `owner_id` tham chiếu `users.id`, `ON DELETE CASCADE`. |
| `shares` | `id` | `note_id`, `expires_at`, `max_views`, `used_views`, `require_auth`, `revoked`, `created_at` | `note_id` tham chiếu `notes.id`, `ON DELETE CASCADE`. |
| `e2e_msgs` | `id` | `note_id`, `sender_id`, `recipient_id`, `eph_pk`, `wrapped_nk`, `created_at` | `note_id` tham chiếu `notes.id`; `sender_id` và `recipient_id` tham chiếu `users.id`; cả ba quan hệ đều `ON DELETE CASCADE`. |

Các cột `kdf_*` lưu tham số KDF phía client gắn với tài khoản; các cột `server_kdf_*` lưu tham số Argon2id dùng để băm `auth_key` ở server. Việc lưu tham số theo từng user giúp server biết cấu hình đã dùng khi xác minh đăng nhập, thay vì chỉ dựa vào một giá trị mặc định toàn cục.

```mermaid
erDiagram
    users ||--o{ notes : owns
    notes ||--o{ shares : has
    notes ||--o{ e2e_msgs : references
    users ||--o{ e2e_msgs : sends
    users ||--o{ e2e_msgs : receives

    users {
        TEXT id PK
        TEXT username UK
        TEXT salt
        INTEGER kdf_m_kib
        INTEGER kdf_t
        INTEGER kdf_p
        TEXT auth_hash
        TEXT server_salt
        INTEGER server_kdf_m_kib
        INTEGER server_kdf_t
        INTEGER server_kdf_p
        TEXT public_key
        TEXT wrapped_uk
        TEXT wrapped_private_key
        INTEGER created_at
    }
    notes {
        TEXT id PK
        TEXT owner_id FK
        TEXT enc_name
        TEXT wrapped_nk
        INTEGER size_bytes
        TEXT blob_path
        INTEGER created_at
    }
    shares {
        TEXT id PK
        TEXT note_id FK
        INTEGER expires_at
        INTEGER max_views
        INTEGER used_views
        INTEGER require_auth
        INTEGER revoked
        INTEGER created_at
    }
    e2e_msgs {
        TEXT id PK
        TEXT note_id FK
        TEXT sender_id FK
        TEXT recipient_id FK
        TEXT eph_pk
        TEXT wrapped_nk
        INTEGER created_at
    }
```

**Hình 2.** Sơ đồ ERD của Database 

**Lưu ý**: Các quan hệ có `ON DELETE CASCADE` được thể hiện bằng các liên kết trong sơ đồ. Xóa một user sẽ kéo theo các note do user sở hữu và các bản ghi phụ thuộc; xóa một note sẽ kéo theo share và E2E message liên quan.

#### 2.3.2. Khởi tạo và quản lý kết nối

Khi mở database, module `db` thực hiện các bước:

1. Tạo thư mục chứa blob và thư mục cha của file database nếu các thư mục chưa tồn tại.
2. Mở một kết nối SQLite duy nhất cho đối tượng `Database`.
3. Bật `PRAGMA foreign_keys = ON` để các ràng buộc khóa ngoại có hiệu lực trên kết nối.
4. Bật `PRAGMA journal_mode = WAL`.
5. Tạo các bảng và index nếu chưa tồn tại, sau đó đặt `PRAGMA user_version` bằng `kSchemaVersion` hiện tại là `1`.

Các index hiện có gồm index trên `notes.owner_id`, `shares.note_id`, `shares.expires_at` và `e2e_msgs.recipient_id`. Các thao tác dùng chung kết nối SQLite được bọc bởi mutex trong `Database::with_db`, tránh việc các module truy cập đồng thời cùng đối tượng kết nối mà không qua cơ chế đồng bộ của lớp database.

#### 2.3.3. Lưu trữ blob và kiểm tra ID

Nội dung blob không được nhét trực tiếp vào SQLite. Database lưu metadata và đường dẫn blob; dữ liệu nhị phân được lưu thành file trong thư mục blob trên filesystem. Hàm tạo đường dẫn blob không sử dụng trực tiếp chuỗi ID do request cung cấp. Trước hết, server kiểm tra ID có đúng định dạng canonical Base64URL hay không, giải mã về đúng 16 byte, mã hóa lại và yêu cầu kết quả phải trùng khớp chuỗi ban đầu. Sau đó ID được chuyển thành chuỗi hex thường gồm 32 ký tự và nối đuôi `.bin` để tạo tên file.

Cách chuyển đổi này giúp tên file không phụ thuộc vào sự phân biệt chữ hoa/chữ thường của Base64URL trên filesystem Windows. ID sai định dạng, sai độ dài, có padding hoặc không canonical sẽ bị từ chối trước khi được dùng để tạo đường dẫn.

### 2.4. Thiết kế xác thực người dùng (`A2`)

Cơ chế xác thực được triển khai trong `server/auth.cpp` và được khởi tạo từ `server/main.cpp`. Server không nhận mật khẩu gốc. Client gửi `auth_key`, là giá trị khóa xác thực được tạo ở phía client; server tiếp tục băm `auth_key` bằng Argon2id với salt riêng phía server và pepper cấu hình từ môi trường.

#### 2.4.1. Cấu hình và bảo vệ bí mật server

Hai biến môi trường bắt buộc:

| Biến | Điều kiện | Mục đích |
|---|---|---|
| `SERVER_PEPPER` | Tối thiểu 32 byte | Pepper cho Argon2id phía server và đầu vào tạo salt giả. |
| `JWT_SECRET` | Tối thiểu 32 byte | Khóa ký JWT HS256. |

Nếu một trong hai biến bị thiếu hoặc ngắn hơn 32 byte, server từ chối khởi động. Hai giá trị không được hardcode hoặc commit vào Git. Các biến tùy chọn liên quan đến khởi tạo server gồm `SERVER_HOST` (mặc định `127.0.0.1`), `SERVER_PORT` (mặc định `8080`), `DB_PATH` (mặc định `data/notes.db`) và `BLOB_DIR` (mặc định `data/blobs`).

Việc thay `SERVER_PEPPER` làm các tài khoản đã đăng ký với database hiện tại không thể đăng nhập bằng cơ chế đang có; thay `JWT_SECRET` làm token đã phát hành không còn xác minh được. Source hiện tại chưa cung cấp cơ chế xoay vòng pepper theo phiên bản.

#### 2.4.2. Các API xác thực

**`GET /api/auth/salt?username=...`**

Endpoint không yêu cầu JWT. Client gọi endpoint này trước khi dẫn xuất khóa xác thực. Nếu username tồn tại, server trả salt và các tham số KDF phía client đã lưu cho user đó. Nếu username không tồn tại, server vẫn trả HTTP `200` với salt giả ổn định theo username và tham số KDF mặc định. Salt giả được dẫn xuất bằng HKDF-SHA256 với `SERVER_PEPPER` làm IKM, salt rỗng và thông tin gồm nhãn `NoteShare/fake-salt/v1`, byte phân cách null và username; độ dài đầu ra là 16 byte.

Response thành công gồm `salt`, `kdf_m_kib`, `kdf_t` và `kdf_p`. Request thiếu username hoặc username sai định dạng trả `400`; lỗi truy vấn database trả `500`.

**`POST /api/auth/register`**

Endpoint không yêu cầu JWT. Body JSON phải có các trường:

| Trường | Yêu cầu |
|---|---|
| `user_id` | ID canonical do client sinh, 16 byte sau giải mã, 22 ký tự Base64URL không padding. |
| `username` | Từ 3 đến 64 ký tự; chỉ chấp nhận chữ cái ASCII, chữ số, `_`, `.` và `-`. |
| `salt` | 16 byte sau giải mã Base64URL. |
| `auth_key` | 32 byte sau giải mã Base64URL. |
| `public_key` | 32 byte; không chấp nhận khóa toàn byte 0. |
| `wrapped_uk` | 60 byte sau giải mã Base64URL. |
| `wrapped_private_key` | 60 byte sau giải mã Base64URL. |

Các tham số KDF phía client có thể được gửi kèm; nếu không có, server dùng mặc định `kdf_m_kib = 65536`, `kdf_t = 3`, `kdf_p = 1`. Nếu có gửi, các trường phải là số nguyên không âm đúng kiểu và nằm trong phạm vi: bộ nhớ từ `65536` đến `1048576` KiB, số vòng từ `3` đến `16`, mức song song từ `1` đến `8`. Trường có mặt nhưng sai kiểu hoặc vượt phạm vi sẽ bị từ chối, không âm thầm thay bằng mặc định.

Sau khi kiểm tra dữ liệu, server tạo `server_salt` ngẫu nhiên 16 byte và tính hash của `auth_key` bằng Argon2id với tham số server `19 MiB`, `t = 2`, `p = 1`, cùng `SERVER_PEPPER`. Server lưu salt và tham số KDF phía client, hash và salt phía server, tham số KDF phía server, public key cùng các khóa đã bọc. Đăng ký thành công trả `201` cùng `user_id` và `username`.

ID hoặc username bị trùng trả `409` với mã tương ứng `duplicate_user_id` hoặc `duplicate_username`; các xung đột unique khác trả `409 conflict`. JSON sai định dạng, trường thiếu/sai kiểu, KDF không hợp lệ, ID/username sai hoặc dữ liệu nhị phân sai định dạng trả `400`. Lỗi lưu tài khoản trả `500`.

**`POST /api/auth/login`**

Body gồm `username` và `auth_key`. Server kiểm tra định dạng username và `auth_key`, truy vấn tài khoản, lấy `auth_hash`, `server_salt` và tham số KDF phía server đã lưu. Server tính Argon2id trên `auth_key` nhận được với salt, tham số và pepper tương ứng, sau đó so sánh kết quả bằng `constant_time_equal`.

Nếu tài khoản không tồn tại, server vẫn thực hiện một lượt Argon2id với dữ liệu giả trước khi trả lỗi xác thực. Trường hợp sai mật khẩu và trường hợp username không tồn tại đều trả `401 invalid_credentials` với cùng nội dung response. Nếu dữ liệu xác thực lưu trong database bị hỏng hoặc truy vấn database thất bại, server trả `500 internal_error`.

Đăng nhập thành công trả `200` gồm `token`, `user_id`, `wrapped_uk` và `wrapped_private_key` để client tiếp tục mở khóa dữ liệu phía người dùng.

#### 2.4.3. JWT và middleware

JWT được ký bằng HS256 với `JWT_SECRET`, thời hạn mặc định 3600 giây (một giờ). Token chứa các claim:

- `sub`: `user_id` của tài khoản.
- `iat`: thời điểm phát hành.
- `exp`: thời điểm hết hạn.
- `jti`: ID token được sinh ngẫu nhiên.

Client gửi token trong header `Authorization: Bearer <token>`. Khi xác minh, server kiểm tra chữ ký, thời hạn, claim `sub` và định dạng canonical của `user_id` trong `sub`.

Middleware `authenticate_request(req, required)` hỗ trợ hai chế độ. Với `required = true`, request thiếu token, token sai hoặc hết hạn không được xác thực. Với `required = false`, request không có header Authorization được chấp nhận ở trạng thái chưa đăng nhập; nếu có header nhưng token sai thì vẫn bị từ chối. Các API ghi chú và E2E được nối với middleware bắt buộc. Riêng endpoint mở link `/s/{share_id}` chỉ yêu cầu xác thực khi metadata của link đặt `require_auth`.

Các lỗi xác thực được trả theo JSON thống nhất với hai trường `error` và `message`. Token không hợp lệ hoặc thiếu ở route bắt buộc trả `401`.

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server / AuthService
    participant DB as SQLite
    participant K as crypto

    C->>S: GET /api/auth/salt?username
    S->>DB: Tìm salt và tham số KDF theo username
    alt Username tồn tại
        DB-->>S: salt + kdf_m_kib/kdf_t/kdf_p
    else Username không tồn tại
        S->>K: HKDF-SHA256(pepper, nhãn + username)
        K-->>S: Salt giả 16 byte
    end
    S-->>C: 200 salt + tham số KDF
    C->>K: Dẫn xuất khóa phía client và tạo auth_key
    C->>S: POST /api/auth/register hoặc /api/auth/login
    alt Đăng ký
        S->>K: Argon2id(auth_key, server_salt, server params, pepper)
        K-->>S: auth_hash
        S->>DB: Lưu user và các tham số KDF
        S-->>C: 201 user_id + username
    else Đăng nhập
        S->>DB: Lấy auth_hash, server_salt, tham số KDF
        S->>K: Argon2id(auth_key, server_salt, server params, pepper)
        K-->>S: Candidate hash
        S->>K: So sánh constant-time
        alt Xác thực thành công
            S->>K: Tạo JWT HS256
            S-->>C: 200 token + user_id + wrapped keys
        else Không hợp lệ
            S-->>C: 401 invalid_credentials
        end
    end
```

**Hình 3.** Sequence Diagram cho đăng ký và đăng nhập. 

**Lưu ý**: Nhánh đăng ký và đăng nhập dùng chung endpoint lấy salt trước đó ở client; phía server tiếp tục băm `auth_key` bằng salt riêng và pepper.

---

## Chương 3. Chi tiết cài đặt — kỹ thuật và tối ưu của TV1

### 3.1. Chống dò username và giảm khác biệt thời gian phản hồi

**Vấn đề:** Nếu endpoint lấy salt trả về trạng thái khác nhau giữa username tồn tại và không tồn tại, hoặc login xử lý username không tồn tại nhanh hơn rõ rệt, người ngoài có thể dùng phản hồi để suy đoán tài khoản nào đã đăng ký.

**Cách triển khai:**

- `/api/auth/salt` luôn trả `200` cho username hợp lệ. Khi không tìm thấy user, server tạo salt giả ổn định theo username bằng HKDF-SHA256 và `SERVER_PEPPER`.
- `/api/auth/login` không kết thúc ngay khi không tìm thấy user. Server vẫn thực hiện Argon2id với dữ liệu giả rồi trả `401 invalid_credentials`.
- So sánh candidate hash với hash đã lưu bằng `constant_time_equal`.
- Response cho sai mật khẩu và username không tồn tại được giữ giống nhau về HTTP status, mã lỗi và nội dung JSON.

**Kết quả theo thiết kế:** Hai trường hợp login thất bại không bị phân biệt qua nội dung response; đường xử lý username không tồn tại vẫn thực hiện phép tính Argon2id. Cách làm này giảm tín hiệu dò username ở luồng login, nhưng không loại bỏ hoàn toàn khả năng dò username ở đăng ký vì `register` vẫn trả `409 duplicate_username` khi tên đã được sử dụng.

### 3.2. Kiểm tra ID canonical và tạo đường dẫn blob an toàn

**Vấn đề:** ID Base64URL có phân biệt chữ hoa/chữ thường. Nếu dùng trực tiếp ID làm tên file trên filesystem không phân biệt hoa/thường, hai ID khác nhau có thể tạo ra đường dẫn xung đột. Ngoài ra, sử dụng trực tiếp chuỗi đầu vào làm đường dẫn có thể tạo rủi ro đường dẫn không hợp lệ.

**Cách triển khai:** Module `validation` kiểm tra ID có đúng 22 ký tự, giải mã Base64URL thành đúng 16 byte và mã hóa lại thành đúng chuỗi ban đầu. Chỉ ID canonical mới được chấp nhận. Khi tạo đường dẫn blob, server chuyển 16 byte ID thành hex thường 32 ký tự và thêm phần mở rộng `.bin`.

**Kết quả theo thiết kế:** Tên file được tạo từ dữ liệu đã xác thực, không sử dụng trực tiếp chuỗi ID tùy ý. Hai ID Base64URL khác nhau do chữ hoa/chữ thường sẽ được ánh xạ thành hai chuỗi hex khác nhau. Test A1 có kiểm tra ID canonical và kiểm tra hai ID khác nhau về hoa/thường tạo ra hai đường dẫn khác nhau.

### 3.3. Quản lý truy cập SQLite

**Vấn đề:** Nhiều module server cùng cần truy cập database; cấu hình foreign key phải được bật trên đúng connection, đồng thời thao tác đọc/ghi cần có cơ chế đồng bộ.

**Cách triển khai:** Server dùng một đối tượng `Database` quản lý một kết nối SQLite. Khi mở kết nối, server bật `PRAGMA foreign_keys = ON` và `PRAGMA journal_mode = WAL`. Các thao tác qua `with_db` được bảo vệ bằng mutex. Các truy vấn có dữ liệu đầu vào trong module xác thực sử dụng prepared statement và bind parameter thay vì ghép chuỗi SQL từ dữ liệu request.

**Kết quả theo thiết kế:** Ràng buộc khóa ngoại được áp dụng trên kết nối dùng chung; WAL được bật để hỗ trợ mô hình đọc/ghi; mutex bảo vệ truy cập kết nối; bind parameter tách dữ liệu đầu vào khỏi câu SQL. Source không cung cấp phép đo hiệu năng định lượng cho WAL hoặc mutex, vì vậy báo cáo không đưa ra phần trăm tăng tốc.

### 3.4. Kiểm tra chặt dữ liệu đăng ký và giới hạn payload

Server kiểm tra định dạng và kích thước các trường nhị phân trước khi lưu. Salt phải giải mã thành 16 byte; `auth_key` thành 32 byte; public key X25519 thành 32 byte và không được toàn 0; các khóa đã bọc phải là 60 byte. Base64URL phải ở dạng canonical không padding.

Tham số KDF phía client được kiểm tra phạm vi trước khi ghi database. Server không chấp nhận trường KDF sai kiểu, âm, vượt `uint32` hoặc ngoài khoảng đã quy định. HTTP server giới hạn payload tối đa ở `51 MiB`; giới hạn này được cấu hình trong `main` để dành phần dung lượng cho file ghi chú tối đa 50 MiB và overhead của định dạng mã hóa theo khối.

### 3.5. Tách metadata khỏi blob

Database chỉ lưu metadata và đường dẫn blob; nội dung nhị phân được lưu thành file riêng. Thiết kế này tách thao tác quản lý tài khoản/metadata khỏi dữ liệu file. Khi xóa ghi chú, API ghi chú xóa bản ghi metadata và xử lý xóa file blob; `ON DELETE CASCADE` trong SQLite xóa các bản ghi share và E2E phụ thuộc vào ghi chú. Lưu ý, bản thân `ON DELETE CASCADE` chỉ tác động lên các hàng trong database, không tự xóa file trên filesystem.

---

## Chương 4. Thách thức và giải pháp — phần TV1

### 4.1. Đồng nhất phiên bản OpenSSL trên các máy

**Thách thức:** Server cần Argon2id, trong khi tài liệu build của dự án yêu cầu OpenSSL từ phiên bản `3.2` để có hỗ trợ này. Nếu mỗi thành viên dùng một phiên bản OpenSSL khác nhau, build hoặc kiểm thử có thể không đồng nhất.

**Giải pháp:** Dự án ghim `builtin-baseline` của vcpkg tại `27c5bb0a5135fc82649f2634cf0488342fd3b058`, tương ứng phiên bản OpenSSL `3.5.10` theo bảng thư viện trong `docs/build.md`. `test_toolchain.cpp` có ba test kiểm tra phiên bản OpenSSL, khả năng sử dụng Argon2id và khả năng dẫn xuất khóa.

### 4.2. Sự cố môi trường build vcpkg trên Windows

Tài liệu build ghi nhận một số vấn đề có thể gặp khi cài và biên dịch dependency: lỗi tải HTTPS `curl error 60` do môi trường proxy/VPN/phần mềm quét HTTPS; thiếu dung lượng ổ đĩa trong lúc biên dịch OpenSSL; và terminal chưa nhận biến môi trường `VCPKG_ROOT`. Hướng dẫn build đã đưa ra cách xử lý tương ứng, bao gồm kiểm tra proxy/VPN, tải thủ công file dependency theo log khi cần, giải phóng thư mục build tạm và mở lại VS Code sau khi thiết lập biến môi trường.

### 4.3. Thay đổi cách sinh ID để phù hợp với KeyWrap và AAD

Theo quyết định G0 v2, client cần biết `object_id` trước khi bọc khóa vì ID được gắn vào AAD. Do đó, `user_id`, `note_id` và `msg_id` chuyển sang ID 16 byte do client sinh, mã hóa Base64URL canonical thành 22 ký tự. `share_id` vẫn do server sinh. Server bổ sung kiểm tra canonical ID và xử lý trường hợp trùng khóa chính bằng mã HTTP `409`.

### 4.4. Hạn chế của cơ chế chống dò username

Salt giả và phép tính Argon2id giả giúp làm đồng nhất phản hồi của login khi username không tồn tại và khi mật khẩu sai. Tuy nhiên, API đăng ký vẫn trả `409 duplicate_username`, nên người gọi có thể nhận biết một username đã tồn tại. Đây là giới hạn đã được ghi trong `docs/A2-auth-api.md`.

### 4.5. Giới hạn quản lý phiên và schema

JWT hiện có thời hạn một giờ và được xác minh bằng chữ ký HS256 cùng claim hết hạn; source server chưa thể hiện cơ chế denylist hoặc refresh token để thu hồi một token trước thời điểm hết hạn.

Database hiện đặt `kSchemaVersion = 1`, tạo bảng bằng `CREATE TABLE IF NOT EXISTS` và ghi `PRAGMA user_version = 1`. Source hiện tại chưa thể hiện chuỗi migration theo từng phiên bản schema hoặc quy trình nâng cấp schema cũ. Vì vậy, không nên mô tả hệ thống đã có cơ chế migration schema hoàn chỉnh.

---

## Chương 5. Kiểm thử — phần TV1

### 5.1. Phương pháp và công cụ

Các test của TV1 sử dụng GoogleTest và được tích hợp vào cấu hình CTest của dự án. Phạm vi gồm kiểm tra toolchain, kiểm tra validation/database trực tiếp và kiểm thử HTTP đối với API xác thực. Test database sử dụng thư mục tạm; HTTP integration test khởi tạo server trên loopback và gửi request đến các endpoint xác thực.

### 5.2. Danh mục test case

Theo phân công trong `docs/huong-dan-viet-bao-cao.md`, TV1 phụ trách 18 test case:

| File kiểm thử | Số case | Nội dung kiểm tra |
|---|---:|---|
| `test/test_toolchain.cpp` | 3 | OpenSSL đạt phiên bản tối thiểu; Argon2id khả dụng; Argon2id thực hiện được thao tác dẫn xuất khóa. |
| `test/server/test_A1.cpp` | 3 | Kiểm tra ID canonical; mở database và tạo blob path an toàn với khác biệt hoa/thường; kiểm tra `ON DELETE CASCADE`. |
| `test/server/test_A2.cpp` | 2 | Salt giả ổn định và khác nhau theo username; phát hành/xác minh JWT và hai chế độ middleware. |
| `test/server/test_auth_http.cpp` | 10 | Đăng ký/đăng nhập; phản hồi giống nhau khi sai mật khẩu và user không tồn tại; ID/username trùng; thiếu trường; JSON lỗi; KDF sai và mặc định; salt sai kích thước; public key toàn 0. |
| **Tổng** | **18** | |

### 5.3. Kết quả kiểm thử

Sau khi kiểm tra trạng thái Git, người thực hiện xác nhận đang ở nhánh `main` và nhánh local đồng bộ với `origin/main`. Lệnh được chạy là `ctest --preset windows-debug`. Kết quả được xác nhận từ terminal:

| Chỉ tiêu | Kết quả |
|---|---:|
| Tổng số test CTest chạy | 92 |
| Passed | 92 |
| Failed | 0 |
| Tỷ lệ thành công | 100% |

Như vậy, trong lần chạy được báo cáo, toàn bộ 100 test do CTest phát hiện đều vượt qua. 

### 5.4. Phạm vi kết luận

Kết quả `100% tests passed` là kết quả của lần chạy CTest trên cấu hình `windows-debug` được người thực hiện cung cấp. Theo danh mục phân công, TV1 phụ trách 18 test case thuộc ba nhóm toolchain, A1 và A2. Do CTest chạy toàn bộ bộ test của dự án, kết quả lần chạy này bao gồm các test được phát hiện trong cấu hình đó, không chỉ riêng nhóm TV1.

Kết quả kiểm thử xác nhận các test hiện có đều vượt qua trong lần chạy này.

---

## Chương 6. Giới hạn đã biết và hướng cải tiến — phần TV1

Các điểm dưới đây được ghi nhận từ tài liệu thiết kế và trạng thái source hiện tại:

1. **Thu hồi JWT:** token hiện có thời hạn một giờ nhưng server chưa có denylist hoặc refresh-token flow để thu hồi token trước hạn. Có thể bổ sung cơ chế quản lý vòng đời token ở phiên bản sau.
2. **Dò username khi đăng ký:** `409 duplicate_username` vẫn có khả năng tiết lộ username đã tồn tại. Có thể bổ sung rate limit và một quy trình xác minh tài khoản phù hợp.
3. **Bảo vệ đường truyền:** server hiện được khởi tạo bằng HTTP server thường; cấu hình mặc định bind vào `127.0.0.1`. Nếu triển khai ngoài localhost, cần bổ sung lớp TLS/HTTPS phù hợp.
4. **Xoay vòng pepper:** thay `SERVER_PEPPER` hiện tại làm các tài khoản trong database không thể đăng nhập. Cần thiết kế lưu phiên bản pepper và quy trình chuyển đổi nếu muốn hỗ trợ rotation.
5. **Migration database:** schema hiện đánh dấu phiên bản `1`, nhưng chưa có logic migration theo từng phiên bản. Cần bổ sung migration có kiểm soát trước khi thay đổi schema ở các phiên bản sau.


---

## Kết luận phần TV1

Phần TV1 tập trung xây dựng nền tảng server, lớp lưu trữ SQLite và cơ chế xác thực. Server có cấu trúc module riêng cho database, validation và authentication; database sử dụng bốn bảng chính, foreign key cascade, WAL và cơ chế quản lý truy cập kết nối; API xác thực hỗ trợ lấy salt, đăng ký, đăng nhập, băm `auth_key` bằng Argon2id và phát hành JWT HS256. Các kiểm tra định dạng ID, khóa và tham số KDF được thực hiện trước khi ghi dữ liệu.

Về kiểm thử, theo phân công TV1 phụ trách 18 test case. Lần chạy `ctest --preset windows-debug` trên nhánh `main` được xác nhận có 100% test passed. Kết quả này được dùng thay cho các trạng thái lịch sử trong log CTest cũ đi kèm source ZIP. Khi ghép báo cáo cuối, TV4 nên lưu output hoặc log của lần chạy cuối để làm bằng chứng kiểm thử.
