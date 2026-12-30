# Báo cáo Lab02 — Phần của TV4 (`D1`, `D2`, `C3b`, `T`, `R`)

> Bản nháp dùng để ghép trực tiếp vào báo cáo PDF cuối cùng, đánh số mục và hình theo `cau-truc-bao-cao.md`.
> **Lưu ý khi xuất PDF:** các khối `mermaid` bên dưới dùng để **xuất thành hình ảnh** (PNG/SVG) rồi chèn vào báo cáo; không dán nguyên văn mã Mermaid hay bất kỳ đoạn mã nguồn nào vào PDF.

---

## Chương 1. Tổng quan ứng dụng

### 1.1. Mục tiêu đề tài

Nhóm xây dựng một ứng dụng client-server cho phép người dùng lưu và chia sẻ ghi chú một cách bảo mật. Ghi chú là một tệp bất kỳ (`.txt`, `.pdf`, `.docx`, ...) có kích thước tối đa 50 MiB. Ứng dụng hoạt động trên một máy hoặc trong mạng nội bộ, điều khiển bằng dòng lệnh, và đáp ứng bốn mục tiêu:

1. Mã hóa ghi chú ngay tại client trước khi tải lên, mỗi ghi chú một khóa riêng.
2. Xác thực người dùng bằng mật khẩu và quản lý phiên bằng token.
3. Chia sẻ ghi chú qua URL tạm thời, có giới hạn thời gian và số lượt mở.
4. Chia sẻ trực tiếp giữa hai người dùng bằng mã hóa đầu-cuối, với khóa phiên dùng một lần.

### 1.2. Mô hình đe dọa

Giả định trung tâm của thiết kế là **server không đáng tin**: server có thể tò mò đọc dữ liệu nó lưu, hoặc bị kẻ tấn công chiếm quyền. Vì vậy server không bao giờ được thấy mật khẩu, khóa ghi chú (`NK`), tên tệp gốc và nội dung gốc.

| Mối đe dọa | Biện pháp | Phần còn lại |
|---|---|---|
| CSDL và kho blob bị đánh cắp | Nội dung, tên tệp và mọi khóa đều ở dạng mã hóa; giá trị xác thực được băm lại bằng Argon2id với salt và pepper | Kẻ tấn công vẫn có thể thử đoán mật khẩu yếu |
| Server sửa, cắt hoặc tráo dữ liệu | AES-256-GCM xác thực từng khối; khóa bọc gắn với mục đích và ID đối tượng | Server vẫn có thể xóa hoặc không trả dữ liệu |
| Server tráo khóa công khai của người nhận | Client tự tính fingerprint, bắt đối chiếu ngoài băng và ghi nhớ khóa đã xác nhận | Phụ thuộc việc người dùng đối chiếu thật |
| Người dùng khác truy cập trái phép | Kiểm tra quyền ở từng API, trả `404` để không lộ sự tồn tại | Không có |
| Người có link dùng quá thời hạn hoặc quá số lượt | Server kiểm tra điều kiện và tăng lượt trong một thao tác | Không thu hồi được tệp đã tải về |
| Nghe lén đường truyền | Nội dung và khóa ghi chú vẫn được mã hóa | Token và `auth_key` đi qua HTTP thường, nên bản hiện tại chỉ dùng an toàn trên cùng máy |

Các mối đe dọa **ngoài phạm vi**: máy client bị cài mã độc, tấn công từ chối dịch vụ, và phân tích siêu dữ liệu. Server vẫn biết ai gửi cho ai, vào lúc nào và kích thước tệp.

### 1.3. Các chức năng đã triển khai

**Chức năng cơ bản, đối chiếu với mục 1.1 của đề:**

| Yêu cầu của đề | Phần đã triển khai | Lệnh tương ứng |
|---|---|---|
| 1. Xác thực người dùng | Đăng ký, đăng nhập, lưu mật khẩu an toàn, phiên JWT 1 giờ | `register`, `login`, `whoami`, `logout` |
| 2. Mã hóa/giải mã ghi chú | AES-256-GCM tại client, giải mã ghi chú cá nhân và ghi chú được chia sẻ | `upload`, `download`, `open`, `receive` |
| 3. Giao diện điều khiển | Liệt kê ghi chú, hủy chia sẻ, xóa ghi chú | `list`, `revoke`, `delete` |
| 4. Giới hạn thời gian truy cập | URL tạm thời có thời hạn, link hết hạn không truy cập được | `share`, `open` |
| Mã hóa đầu-cuối (mục Giới thiệu và 2.1) | Trao đổi khóa X25519, khóa phiên duy nhất cho mỗi lần gửi, hủy sau khi dùng | `fingerprint`, `send`, `inbox`, `receive` |

**Tính năng nâng cao:**

- Giới hạn số lượt mở link và tùy chọn bắt buộc đăng nhập khi mở link.
- Tự động xóa link hết hạn bằng luồng nền trên server.
- Mã hóa theo khối 64 KiB, hỗ trợ tệp đến 50 MiB và phát hiện cắt, đảo, ghép khối.
- Mã hóa cả tên tệp.
- Phân cấp khóa có khóa kho `UK`, làm nền cho việc đổi mật khẩu mà không phải mã hóa lại ghi chú.
- Chống dò tên tài khoản khi đăng nhập bằng salt giả và phép băm giả.
- Ghi nhớ fingerprint đã xác nhận và chặn khi khóa công khai bị thay đổi.

### 1.4. Hướng dẫn biên dịch và chạy chương trình

**Yêu cầu môi trường:** Windows x64, Visual Studio 2022 (hoặc Build Tools) với gói "Desktop development with C++", Git, CMake từ 4.4.5 và vcpkg. Biến môi trường `VCPKG_ROOT` phải trỏ tới thư mục vcpkg. Các thư viện được vcpkg tự tải và biên dịch đúng phiên bản nhóm đã ghim, nên lần đầu có thể mất vài chục phút và cần vài GB trống.

**Biên dịch và kiểm thử:** mở PowerShell tại thư mục mã nguồn và chạy lần lượt:

| Bước | Lệnh |
|---|---|
| Cấu hình | `cmake --preset windows` |
| Biên dịch | `cmake --build --preset windows-debug` |
| Chạy toàn bộ kiểm thử | `ctest --preset windows-debug -j 4` |

Chương trình tạo ra nằm tại `build\windows\server\Debug\server.exe` và `build\windows\client\Debug\client.exe`.

**Cấu hình server** hoàn toàn qua biến môi trường:

| Biến | Bắt buộc | Mặc định | Ý nghĩa |
|---|---|---|---|
| `SERVER_PEPPER` | Có | Không có | Bí mật dùng khi băm giá trị xác thực, tối thiểu 32 byte |
| `JWT_SECRET` | Có | Không có | Khóa ký token, tối thiểu 32 byte |
| `SERVER_HOST`, `SERVER_PORT` | Không | `127.0.0.1`, `8080` | Địa chỉ lắng nghe |
| `DB_PATH`, `BLOB_DIR` | Không | `data/notes.db`, `data/blobs` | Nơi lưu dữ liệu |
| `CLEANUP_INTERVAL_SEC` | Không | `60` | Chu kỳ dọn link hết hạn (1 đến 86.400 giây) |
| `CLEANUP_GRACE_SEC` | Không | `86400` | Thời gian giữ link sau khi hết hạn (0 đến 2.592.000 giây) |

Server từ chối khởi động nếu thiếu bí mật, bí mật quá ngắn hoặc cấu hình sai. Hai bí mật phải được sinh ngẫu nhiên và giữ nguyên giữa các lần chạy: đổi `SERVER_PEPPER` thì tài khoản cũ không đăng nhập được nữa.

**Cấu hình client (tùy chọn):** `LAB02_SERVER` (địa chỉ server), `LAB02_HOME` (thư mục lưu phiên), `LAB02_PASSWORD` (chỉ dành cho kịch bản kiểm thử tự động; dùng bình thường thì nhập mật khẩu tại terminal).

**Bảng lệnh của client:**

| Lệnh | Chức năng |
|---|---|
| `info` | Xem phiên bản OpenSSL và trạng thái Argon2id |
| `register -u <tên>` | Đăng ký tài khoản |
| `login -u <tên>` | Đăng nhập, lưu phiên |
| `whoami` | Xem phiên hiện tại |
| `logout` | Xóa phiên trên máy này |
| `upload <tệp>` | Mã hóa và tải ghi chú lên |
| `list [--ids-only]` | Liệt kê ghi chú |
| `download <id> [-o <tệp>] [--force]` | Tải về và giải mã |
| `delete <id>` | Xóa ghi chú cùng các link và thư liên quan |
| `share <id> [--expires <giây>] [--max-views <lượt>] [--require-auth]` | Tạo URL tạm thời, mặc định 1 giờ, tối đa 30 ngày |
| `open "<url>" [-o <tệp>] [--force]` | Mở URL chia sẻ |
| `revoke <share_id>` | Hủy URL chia sẻ |
| `fingerprint [<tên>]` | Xem fingerprint của mình hoặc của người khác |
| `send <id> --to <tên> [--fingerprint "<chuỗi>"]` | Gửi ghi chú đầu-cuối |
| `inbox [--ids-only]` | Xem hộp thư |
| `receive <id thư> [-o <tệp>] [--force]` | Nhận và giải mã thư |

**Kịch bản dùng thử:** khởi động server ở một terminal. Ở terminal thứ hai, Alice đăng ký, đăng nhập, tải lên một tệp rồi tạo link; người khác mở link bằng lệnh `open`. Để thử gửi đầu-cuối trên cùng một máy, Bob dùng terminal thứ ba với `LAB02_HOME` trỏ tới thư mục khác, chạy `fingerprint` và đọc chuỗi cho Alice; Alice chạy `send`, đối chiếu chuỗi rồi xác nhận; Bob chạy `inbox` và `receive`.

---

## Chương 2. Thiết kế và kiến trúc (phần TV4)

### 2.2. Thư viện và thuật toán dùng trong phần TV4

| Thành phần | Cơ sở | Vai trò | Lưu ý sử dụng |
|---|---|---|---|
| X25519 (OpenSSL 3.5.10) | RFC 7748 | Trao đổi khóa Diffie-Hellman trong `D1` | Khóa tạm mới cho mỗi lần gửi; từ chối điểm bậc thấp |
| HKDF-SHA256 (OpenSSL 3.5.10) | RFC 5869 | Dẫn xuất khóa phiên từ bí mật chung | Không dùng thẳng bí mật chung làm khóa; có salt và nhãn riêng cho giao thức |
| AES-256-GCM (OpenSSL 3.5.10) | NIST SP 800-38D | Bọc `NK` bằng khóa phiên | Nonce ngẫu nhiên 12 byte; ID thư nằm trong dữ liệu xác thực kèm |
| SHA-256 (OpenSSL 3.5.10) | FIPS 180-4 | Tính fingerprint của khóa công khai | Client tự tính, không nhận từ server |
| SQLite 3.55.0 | Thư viện CSDL nhúng phổ biến | Lưu thư `D2`, xóa link hết hạn `C3b` | Câu lệnh có tham số, không ghép chuỗi |
| cpp-httplib 0.71.0, nlohmann-json 3.12.0 | Thư viện C++ phổ biến | API `D2` | Kiểm tra kiểu nội dung, kích thước và từng trường trước khi xử lý |
| GoogleTest 1.18.0, CTest | Framework kiểm thử C++ phổ biến | Kiểm thử | Chỉ dùng khi kiểm thử |

### 2.6. Tự động xóa link hết hạn (`C3b`)

Việc **chặn truy cập** và việc **xóa dữ liệu** được tách riêng. Link hết hạn bị từ chối ngay khi có người mở, không phụ thuộc luồng dọn dẹp. Nhờ vậy, dù luồng này chạy chậm hoặc gặp lỗi, link quá hạn vẫn không mở được. `C3b` chỉ xóa phần siêu dữ liệu không còn dùng.

Server chạy một luồng nền, dọn một lần ngay khi khởi động (để xử lý cả các link hết hạn trong lúc server tắt) rồi lặp lại theo chu kỳ, mặc định 60 giây. Một link bị xóa khi thời điểm hết hạn cộng thời gian giữ thêm đã trôi qua. Thời gian giữ thêm mặc định 24 giờ, để người mở nhận được thông báo "đã hết hạn" thay vì "không tồn tại".

| Trạng thái link | Phản hồi khi mở |
|---|---|
| Còn hiệu lực | `200` |
| Hết hạn hoặc hết lượt, chưa dọn | `410` |
| Đã hủy | `404` |
| Đã dọn | `404` |

Link đã hủy hoặc hết lượt cũng được xóa theo thời hạn của chính nó, vì mọi link đều có thời hạn tối đa 30 ngày. Luồng dọn dẹp **không** xóa ghi chú, blob hay thư đầu-cuối: các dữ liệu này không có thời hạn và thuộc quyền quyết định của chủ ghi chú.

### 2.7. Thiết kế mã hóa đầu-cuối (`D1`, `D2`)

#### 2.7.1. Giao thức trao đổi khóa (`D1`)

Mỗi tài khoản có một cặp khóa X25519 dài hạn, tạo lúc đăng ký. Khóa riêng chỉ rời client ở dạng đã bọc bằng `UK`. Khi gửi ghi chú, người gửi kết hợp một cặp khóa **tạm thời** với khóa công khai dài hạn của người nhận:

1. Sinh cặp khóa tạm (`eph_sk`, `eph_pk`) mới cho mỗi lần gửi.
2. Tính bí mật chung: `ss = X25519(eph_sk, recipient_pk)`.
3. Dẫn xuất khóa phiên 32 byte: `session_key = HKDF-SHA256(ikm = ss, salt = eph_pk || recipient_pk, info = "NoteShare/e2e/v1")`.
4. Bọc khóa ghi chú: `wrapped_nk = AES-256-GCM(session_key, NK)`, với `msg_id` nằm trong dữ liệu xác thực kèm.
5. Xóa `eph_sk`, `ss`, `session_key` khỏi bộ nhớ ngay sau lần dùng cuối.

Người nhận tính `ss = X25519(recipient_sk, eph_pk)`, có cùng kết quả, dẫn xuất lại khóa phiên, mở `NK`, rồi cũng xóa `ss` và `session_key`.

Cách làm này đáp ứng yêu cầu của đề về "một khóa phiên duy nhất" và "bị hủy sau khi sử dụng". Lý do của các lựa chọn chính:

- **Đưa hai khóa công khai vào salt:** gắn khóa phiên với đúng cặp khóa đang trao đổi.
- **Nhãn `info` riêng, có phiên bản:** khóa phiên không trùng với khóa dẫn xuất cho mục đích khác, và có thể nâng cấp giao thức về sau.
- **`msg_id` trong dữ liệu xác thực kèm:** gói của thư này không dùng được cho thư khác.
- **Từ chối điểm bậc thấp:** kẻ tấn công không ép được bí mật chung về giá trị biết trước.

Gói gửi lên server gồm ba trường văn bản base64url ở dạng chính tắc:

| Trường | Kích thước gốc | Số ký tự |
|---|---|---|
| `msg_id` | 16 byte | 22 |
| `eph_pk` | 32 byte | 43 |
| `wrapped_nk` (nonce 12, bản mã 32, tag 16) | 60 byte | 80 |
| **Tổng** | **108 byte** | **145** |

#### 2.7.2. API chia sẻ đầu-cuối (`D2`)

| Phương thức và đường dẫn | Chức năng | Thành công |
|---|---|---|
| `GET /api/users/{username}/public-key` | Lấy khóa công khai của một người dùng | `200` |
| `POST /api/e2e/send` | Gửi gói khóa đã bọc | `201` |
| `GET /api/e2e/inbox` | Xem hộp thư, mới nhất trước | `200` |
| `GET /api/e2e/inbox/{msg_id}/blob` | Tải blob mã hóa của một thư | `200` |

Cả bốn API đều yêu cầu JWT. Danh tính người gọi lấy từ token, không lấy từ dữ liệu gửi lên. Người gửi phải là chủ ghi chú, và chỉ người nhận tải được blob của thư. Mọi trường hợp không có quyền đều trả `404`, giống trường hợp không tồn tại. Khi chủ ghi chú xóa ghi chú, các thư liên quan tự mất theo nhờ ràng buộc khóa ngoại.

Các mã lỗi khác: `400` dữ liệu sai định dạng, `401` chưa đăng nhập, `409` trùng ID thư, `415` sai kiểu nội dung, `500` lỗi CSDL.

> **Hình 8. Trình tự chia sẻ đầu-cuối (xuất ảnh trước khi đưa vào PDF):**

```mermaid
sequenceDiagram
    autonumber
    actor A as Alice (client gửi)
    participant S as Server (không đáng tin)
    actor B as Bob (client nhận)
    B-->>A: Đọc fingerprint qua kênh ngoài (gọi điện, gặp mặt)
    A->>S: Hỏi khóa công khai của Bob
    S-->>A: recipient_pk
    A->>A: Tự tính SHA-256(recipient_pk), đối chiếu fingerprint
    A->>S: Lấy siêu dữ liệu ghi chú
    S-->>A: NK đã bọc bằng UK
    A->>A: Mở NK bằng UK
    A->>A: Sinh eph_sk, eph_pk và tính ss = X25519(eph_sk, recipient_pk)
    A->>A: session_key = HKDF(ss, eph_pk + recipient_pk, nhãn e2e)
    A->>A: Bọc NK bằng session_key, gắn msg_id
    A->>A: Xóa eph_sk, ss, session_key
    A->>S: Gửi msg_id, eph_pk, wrapped_nk (145 ký tự)
    S->>S: Kiểm tra Alice là chủ ghi chú, lưu thư
    B->>S: Xem hộp thư
    S-->>B: msg_id, eph_pk, wrapped_nk, tên tệp mã hóa
    B->>B: ss = X25519(recipient_sk, eph_pk), tính lại session_key
    B->>B: Mở NK, xóa ss và session_key
    B->>S: Tải blob của thư
    S->>S: Kiểm tra Bob là người nhận
    S-->>B: Blob mã hóa
    B->>B: Giải mã vào tệp tạm, xác thực đủ mọi khối rồi mới lưu
```

#### 2.7.3. Quy tắc tin khóa công khai

Trao đổi Diffie-Hellman không tự chống được tấn công người đứng giữa. Nếu server trả khóa của chính nó thay cho khóa của Bob, Alice sẽ vô tình mã hóa cho server. Do đó client **không gửi khi chưa tin khóa**, theo mô hình tin ở lần đầu có xác nhận và ghi nhớ về sau (TOFU kết hợp ghim khóa):

1. **Người dùng cung cấp fingerprint:** phải khớp với khóa server trả về, nếu không thì dừng.
2. **Đã xác nhận trước đó:** khớp thì gửi, không hỏi lại. Nếu khóa đã thay đổi thì dừng và cảnh báo, không cho bỏ qua bằng cách gõ `y`. Muốn tiếp tục, người dùng phải đối chiếu lại và cung cấp fingerprint mới.
3. **Lần đầu:** hiện fingerprint và hỏi, mặc định là không. Nếu chương trình không chạy trong terminal tương tác thì từ chối.

Fingerprint đã xác nhận được lưu trong `known_keys.json`, tách theo địa chỉ server và tên người dùng. Tệp hỏng được báo là lỗi, không coi như lần đầu, vì nếu không kẻ tấn công chỉ cần làm hỏng tệp là vô hiệu hóa được cơ chế này. Khi xem fingerprint của chính mình, client tính từ khóa riêng rồi so với khóa server đang phát, nên phát hiện được việc server phát khóa sai cho người khác.

> **Hình 9. Lưu đồ kiểm tra và ghi nhớ fingerprint (xuất ảnh trước khi đưa vào PDF):**

```mermaid
flowchart TD
    S["Lệnh send"] --> G["Lấy khóa công khai từ server,<br/>client tự tính SHA-256"]
    G --> Q1{"Có tham số<br/>--fingerprint?"}
    Q1 -- "Có" --> C1{"Khớp khóa<br/>server trả về?"}
    C1 -- "Không" --> X1["Dừng: khóa có thể bị tráo"]
    C1 -- "Có" --> SAVE["Lưu vào known_keys.json"]
    Q1 -- "Không" --> F{"Đọc được<br/>known_keys.json?"}
    F -- "Tệp hỏng" --> X2["Dừng: báo tệp hỏng"]
    F -- "Được, hoặc chưa có tệp" --> Q2{"Người nhận đã<br/>xác nhận trước đó?"}
    Q2 -- "Rồi" --> C2{"Khớp với<br/>bản đã lưu?"}
    C2 -- "Có" --> OK["Bọc NK và gửi"]
    C2 -- "Không" --> X3["Dừng: khóa đã thay đổi"]
    Q2 -- "Chưa" --> T{"Đang ở terminal<br/>tương tác?"}
    T -- "Không" --> X4["Dừng: yêu cầu --fingerprint"]
    T -- "Có" --> ASK{"Người dùng đối chiếu<br/>và gõ y?"}
    ASK -- "Không" --> X5["Dừng: không gửi"]
    ASK -- "Có" --> SAVE
    SAVE --> OK
```

#### 2.7.4. Phạm vi bảo vệ

| Tình huống | Kết quả |
|---|---|
| Server hoặc người thứ ba đọc gói trong hộp thư | Không mở được, vì không có khóa riêng của người nhận |
| Gói bị sửa, hoặc bị gắn sang thư khác | Xác thực thất bại |
| Server tráo sang ghi chú khác | `NK` không giải mã được blob của ghi chú kia |
| Server tráo khóa công khai của người nhận | Bị phát hiện, với điều kiện người dùng đã đối chiếu fingerprint |
| Server sửa tên người gửi | **Không phát hiện được** (giới hạn đã biết) |
| Khóa riêng dài hạn của người nhận bị lộ | **Các gói cũ mở được**, vì phía nhận dùng khóa tĩnh |

Hai dòng cuối là giới hạn của kiểu trao đổi khóa tạm-tĩnh. Người nhận không trực tuyến lúc gửi nên không thể sinh khóa tạm cùng lúc. Lệnh `inbox` luôn in lưu ý rằng tên người gửi không được xác thực bằng mật mã.

---

## Chương 3. Chi tiết cài đặt — Kỹ thuật và tối ưu (phần TV4)

Chương này trình bày các kỹ thuật chính trong `D1`, `D2` và `C3b`, kèm lý do và kết quả thực tiễn.

### 3.1. Bảng tổng hợp các kỹ thuật và hiệu quả thực tiễn

| Kỹ thuật / Tối ưu | Module | Lý do áp dụng | Kết quả thực tiễn |
|---|---|---|---|
| **Chia sẻ đầu-cuối không tải lại nội dung** | `D1`, `D2` | Mã hóa lại tệp cho từng người nhận tốn băng thông và dung lượng | Mỗi lần gửi chỉ có **145 ký tự** dữ liệu khóa; với tệp `50 MiB`, lệnh gửi nhanh hơn tải lên khoảng **58%** |
| **Gộp nonce vào `wrapped_nk`** | `D1` | Nonce đã nằm trong gói bọc khóa, lưu riêng là dư và có thể lệch nhau | Bỏ được một cột trong bảng `e2e_msgs`; mọi khóa bọc cùng định dạng `60 byte` |
| **Xóa khóa ngay sau lần dùng cuối** | `D1` | Rút ngắn thời gian khóa tồn tại trong bộ nhớ | `eph_sk`, bí mật chung và `session_key` bị ghi đè cả khi thành công lẫn khi có lỗi |
| **So sánh fingerprint linh hoạt** | `D1` | Người dùng chép tay chuỗi 64 chữ số thập lục phân | Chấp nhận hoa/thường, dấu cách, `:`, `-`; vẫn đòi đủ `256 bit` và so sánh hằng thời gian |
| **Kiểm tra khóa người nhận trước khi hỏi mật khẩu** | `D2` | Không mở khóa tài khoản khi chưa chắc sẽ gửi | Khóa bị tráo thì dừng sớm, khóa của người gửi chưa hề được mở |
| **Giải mã vào tệp tạm, kiểm tra tên tệp** | `D2` | Tệp đích không được chứa dữ liệu chưa xác thực; tên tệp do người gửi đặt | Dữ liệu bị sửa thì không để lại tệp đích; tên chứa đường dẫn bị từ chối |
| **Xem hộp thư chỉ gồm ID (`--ids-only`)** | `D2` | Nhiều khi chỉ cần biết có thư | Không hỏi mật khẩu, không chạy Argon2id |
| **Dọn link bằng một câu lệnh xóa có chỉ mục** | `C3b` | Không phải đọc từng link rồi xóa từng cái | Một câu lệnh cho mỗi chu kỳ, dùng chỉ mục sẵn có trên cột `expires_at` |
| **Luồng dọn dừng được ngay** | `C3b` | Chờ cố định làm việc dừng luồng có thể mất tới một chu kỳ | Dùng biến điều kiện, luồng thức dậy ngay khi được yêu cầu dừng |

---

### 3.2. Phân tích chi tiết các kỹ thuật nổi bật

#### 3.2.1. Chia sẻ đầu-cuối không tải lại nội dung (`D1`, `D2`)

Nếu mã hóa lại tệp cho từng người nhận, người gửi phải tải lên lại toàn bộ nội dung và server lưu thêm một bản cho mỗi người. Thực ra nội dung đã được mã hóa bằng `NK`, nên người gửi chỉ cần bọc lại `NK` cho người nhận. Mọi người nhận dùng chung một blob mã hóa.

Kết quả đo:

| Tệp gốc | Blob mã hóa | Tải lên | Gửi đầu-cuối | Nhận và giải mã |
|---|---|---|---|---|
| `1 MiB` | `1.048.849 byte` | `0,22 s` | `0,25 s` | `0,23 s` |
| `10 MiB` | `10.488.337 byte` | `0,27 s` | `0,24 s` | `0,34 s` |
| `50 MiB` | `52.441.617 byte` | `0,58 s` | `0,24 s` | `0,86 s` |

*(Điều kiện đo: bản Release, client và server trên cùng một máy Windows, trung vị của 5 lần chạy, tính cả thời gian khởi động lệnh và Argon2id.)*

Với tệp `50 MiB`, dữ liệu phải gửi giảm hơn **99,999%** và thời gian giảm khoảng **58%**. Với tệp `1 MiB`, thời gian gần như không khác, vì phần lớn thời gian (khoảng `0,2 s`) là để mở khóa tài khoản bằng Argon2id. Lợi ích về thời gian sẽ lớn hơn trên mạng thật, nơi băng thông thấp hơn nhiều so với kết nối nội bộ trong một máy.

#### 3.2.2. Vòng đời của khóa phiên (`D1`)

Đề yêu cầu khóa phiên bị hủy sau khi sử dụng. Ba giá trị nhạy cảm được xóa tại đúng thời điểm không còn cần đến:

1. **Bí mật chung** bị xóa ngay khi đã dẫn xuất xong khóa phiên.
2. **Khóa riêng tạm** bị xóa ngay sau đó, trước cả bước bọc `NK`.
3. **Khóa phiên** bị xóa ngay sau khi bọc hoặc mở `NK`.

Nếu có lỗi giữa chừng, lớp `SecureBytes` tự ghi đè vùng nhớ khi đối tượng bị hủy, nên không có nhánh nào để sót khóa. Người gửi cũng không tự mở lại được gói đã gửi, vì khóa riêng tạm không được lưu ở đâu.

#### 3.2.3. Nhận tệp an toàn (`D2`)

Khi nhận thư, cả nội dung lẫn tên tệp đều đến từ bên ngoài. Client giải mã vào một tệp tạm nằm cạnh tệp đích và chỉ đổi thành tệp đích khi mọi khối đã được xác thực. Tên tệp sau khi giải mã bị từ chối nếu chứa đường dẫn hoặc ký tự điều khiển; khi đó người nhận tự chọn tên bằng `-o`. Nhờ vậy người gửi không thể ghi tệp ra ngoài thư mục hiện tại của người nhận.

#### 3.2.4. Luồng dọn dẹp bền vững (`C3b`)

Luồng nền dùng chung kết nối CSDL với các API, nên được thiết kế để không ảnh hưởng tới việc phục vụ: mỗi chu kỳ chỉ giữ khóa CSDL trong một câu lệnh. Lỗi khi dọn được ghi ra log và chu kỳ sau thử lại; ngoại lệ không được thoát khỏi luồng, vì như vậy sẽ kết thúc cả tiến trình server.

---

## Chương 4. Thách thức và giải pháp (phần TV4)

Khi thực hiện `D1`, `D2`, `C3b` và `T`, TV4 gặp và xử lý 7 vấn đề chính:

| STT | Vấn đề gặp phải | Module | Giải pháp áp dụng |
|---|---|---|---|
| 1 | Giao diện giữa `A0`, `B1` và thiết kế chung chưa khớp nhau | `D1`, `D2` | Rà soát sớm, chốt lại bằng tài liệu `G0 v2` |
| 2 | Phải hỏi khóa công khai từ chính server không đáng tin | `D2` | Đối chiếu fingerprint ngoài băng, ghi nhớ và dừng khi khóa đổi |
| 3 | Lỗi của người gọi lẫn với dữ liệu xấu từ server | `D1` | Tách hai loại lỗi riêng |
| 4 | Lỗi CSDL bị hiểu nhầm là "không tìm thấy" | `D2` | Trả `500` riêng cho lỗi CSDL |
| 5 | Người nhận cần tải blob không thuộc sở hữu của mình | `D2` | Thêm đường tải riêng theo ID thư |
| 6 | Xóa link hết hạn làm mất lý do từ chối | `C3b` | Giữ link thêm một khoảng thời gian trước khi xóa |
| 7 | Kiểm thử chương trình thật dễ trượt ngẫu nhiên | `T` | Mỗi bài kiểm thử có môi trường riêng |

### 4.1. Lệch giao diện giữa các module (`D1`, `D2`)

Khi rà soát `A0` và `B1` trước lúc viết `D1`, TV4 phát hiện các module chưa khớp nhau. Phép bọc khóa cần ID của đối tượng ngay tại client, trong khi thiết kế ban đầu để CSDL tự sinh ID. Bảng thư có cột nonce dư, nhãn dẫn xuất khóa chưa thống nhất, và người nhận chưa có đường tải blob.

- **Giải pháp:** nhóm chốt lại bằng tài liệu `G0 v2`. Client sinh `user_id`, `note_id`, `msg_id`; bỏ cột nonce; thống nhất nhãn `NoteShare/e2e/v1`; thêm API tải blob riêng cho người nhận.

### 4.2. Trao đổi khóa qua một server không đáng tin (`D2`)

Client phải hỏi chính server về khóa công khai của người nhận, trong khi server là bên cần đề phòng. Một server bị chiếm quyền có thể trả khóa của nó để đọc trộm.

- **Giải pháp:** client tự tính fingerprint, bắt đối chiếu ngoài băng ở lần đầu, ghi nhớ và dừng hẳn khi khóa thay đổi (mục 2.7.3). API cố ý không trả sẵn fingerprint để không ai dùng nhầm giá trị do server tính.

### 4.3. Phân biệt lỗi của người gọi và dữ liệu xấu từ server (`D1`)

Cùng một lỗi "khóa sai kích thước" có thể do client gọi sai, hoặc do server trả dữ liệu độc hại. Gộp chung làm thông báo sai và khó tìm nguyên nhân.

- **Giải pháp:** khóa riêng cục bộ sai được báo là đối số không hợp lệ (`InvalidArgument`). Mọi trường nhận từ server sai định dạng, kể cả điểm bậc thấp, được báo là dữ liệu hỏng (`MalformedData`).

### 4.4. Lỗi CSDL bị hiểu nhầm là "không tìm thấy" (`D2`)

Nếu truy vấn lỗi mà trả `404`, người nhận sẽ tưởng thư đã bị xóa.

- **Giải pháp:** cả bốn API đầu-cuối trả `500` cho lỗi CSDL và chỉ trả `404` khi dữ liệu thật sự không tồn tại hoặc người gọi không có quyền. Trường hợp này có kiểm thử riêng.

### 4.5. Cho người nhận tải blob mà không nới quyền ghi chú (`D2`)

API ghi chú chỉ cho chủ sở hữu tải blob. Nới điều kiện ở đó dễ gây lỗ hổng truy cập chéo.

- **Giải pháp:** thêm đường tải riêng theo ID thư, chỉ kiểm tra người gọi có phải người nhận không. Quy tắc của API ghi chú giữ nguyên.

### 4.6. Xóa dữ liệu hết hạn mà vẫn báo đúng lý do (`C3b`)

Nếu xóa link ngay khi hết hạn, người mở chỉ nhận được "không tồn tại" và không biết link đã hết hạn.

- **Giải pháp:** giữ link thêm một khoảng thời gian cấu hình được, mặc định 24 giờ, rồi mới xóa. Việc chặn truy cập không phụ thuộc khoảng này.

### 4.7. Kiểm thử chương trình thật một cách ổn định (`T`)

Kiểm thử đầu-cuối phải khởi động nhiều tiến trình, nên dễ đụng cổng, dùng chung dữ liệu hoặc trượt ngẫu nhiên do chờ chưa đủ lâu.

- **Giải pháp:** mỗi bài kiểm thử có server, cổng, CSDL và thư mục phiên riêng, tự xóa sau khi xong, nên chạy song song được. Bộ kiểm thử đã được chạy lặp lại ba lần, không có lần nào trượt.

---

## Chương 5. Kiểm thử

### 5.1. Phương pháp và công cụ kiểm thử

Nhóm dùng **GoogleTest 1.18.0**, chạy tự động qua **CTest**. Kiểm thử chia thành bốn lớp:

1. **Đối chiếu vector chuẩn:** so kết quả với giá trị công bố của NIST (AES-GCM), RFC 5869, RFC 7748 và RFC 4648.
2. **Kiểm thử đơn vị:** từng hàm, gồm trường hợp biên và dữ liệu bị sửa.
3. **Kiểm thử tích hợp:** API và client qua HTTP thật, với CSDL tạm.
4. **Kiểm thử đầu-cuối (`T`):** chạy chính tệp thực thi `server` và `client` như người dùng gõ lệnh. Lớp này cần thiết vì ba lớp trên gọi thẳng hàm bên trong, không kiểm tra được việc đọc tham số dòng lệnh, biến môi trường và quá trình khởi động.

### 5.2. Danh mục và kết quả kiểm thử

#### 5.2.1. Tổng hợp toàn nhóm theo yêu cầu của đề

Mỗi tệp được xếp vào nhóm chính của nó.

| Nhóm yêu cầu (mục 2.1 của đề) | Tệp kiểm thử (số ca) | Tổng |
|---|---|---|
| Nền tảng | `test_toolchain` (3) | 3 |
| Xác thực | `test_A1` (3), `test_A2` (2), `test_auth_http` (10), `test_A3_session` (11), `test_A3_flow` (7) | 33 |
| Mã hóa/giải mã | `test_primitives` (25), `test_chunked` (15), `test_keywrap` (6), `test_account` (17), `test_B3_flow` (5) | 68 |
| Giới hạn truy cập và quản lý ghi chú | `test_C1_API` (6), `test_C1_CLI` (7), `test_C3b` (7) | 20 |
| Mã hóa đầu-cuối | `test_e2e` (10), `test_D2` (7), `test_D2_CLI` (8) | 25 |
| Kiểm thử đầu-cuối, phủ cả bốn nhóm | `test_e2e_app` (19) | 19 |
| **Tổng** | **18 tệp** | **168** |

Một ca kiểm tra quyền tệp kiểu POSIX chỉ biên dịch trên Linux/macOS, nên trên Windows có **167 ca**. Phân theo thành viên: TV1 18 ca (gồm 3 ca nền tảng), TV2 81 ca, TV3 18 ca, TV4 51 ca.

**Kết quả chạy toàn bộ trên Windows x64, MSVC 19.44:**

| Cấu hình | Số ca | Đạt | Trượt | Thời gian |
|---|---|---|---|---|
| Release, chạy song song | 167 | 167 | 0 | `24 s` |
| Debug, 4 ca song song | 167 | 167 | 0 | `124 s` |

> **CẦN BỔ SUNG:** ảnh chụp kết quả `ctest` trên bản nộp cuối cùng, và 1–2 ảnh chạy thử CLI. Nếu số ca hoặc thời gian khác thì cập nhật các bảng ở mục này.

#### 5.2.2. Kiểm thử của TV4

Kết quả chạy ngày **29/12/2026**, bản `windows-debug`, mã nguồn tại commit `46b7c66`:

| Tệp kiểm thử | Module | Nội dung kiểm thử chính | Kết quả (Windows) | Thời gian |
|---|---|---|---|---|
| `test_e2e.cpp` | `D1` | Hằng số giao thức; khớp với RFC 7748 và HKDF; mỗi lần gửi một khóa phiên mới; người thứ ba và gói bị sửa đều thất bại; tách hai loại lỗi; định dạng chính tắc; phát hiện khóa bị tráo | **10 / 10 Passed** | `0,81 s` |
| `test_D2.cpp` | `D2` (server) | Tra khóa công khai; vòng đời một thư; xóa theo ghi chú; chặn truy cập chéo; trùng ID; dữ liệu sai; lỗi CSDL trả `500`; tích hợp JWT thật | **7 / 7 Passed** | `6,06 s` |
| `test_D2_CLI.cpp` | `D2` (client) | Gửi và nhận; xác nhận lần đầu; phát hiện khóa đổi; tệp ghi nhớ bị hỏng; dữ liệu bị sửa không để lại tệp; phản hồi độc hại từ server | **8 / 8 Passed** | `89,92 s` |
| `test_C3b.cpp` | `C3b` | Chỉ xóa link quá thời gian giữ; không đụng ghi chú, blob và thư; dọn khi khởi động và theo chu kỳ; dừng ngay; `410` rồi `404` | **7 / 7 Passed** | `0,99 s` |
| `test_e2e_app.cpp` | `T` | 19 kịch bản đầu-cuối, chi tiết ở bảng dưới | **19 / 19 Passed** | `318,31 s` |
| **Tổng phần TV4** | `D1`, `D2`, `C3b`, `T` | **5 tệp kiểm thử** | **51 / 51 Passed (100%)** | **`416,09 s`** |

*(Thời gian là tổng của từng ca khi chạy 4 ca song song, nên lớn hơn thời gian chờ thực tế.)*

**Các kịch bản đầu-cuối tiêu biểu (`T`):**

| Nhóm | Kịch bản | Kết quả mong đợi |
|---|---|---|
| Xác thực (4 ca) | Sai mật khẩu và tài khoản không tồn tại | Thông báo giống hệt nhau |
| | Token thiếu, giả mạo, hết hạn | `401` |
| | Server có bí mật ngắn hơn 32 byte | Không khởi động |
| Mã hóa (5 ca) | Tệp `.txt`, `.pdf`, `.docx`, rỗng, tên có dấu | Giải mã giống bản gốc từng byte |
| | Tệp đúng 50 MiB, và 50 MiB cộng 1 byte | Chấp nhận, và từ chối |
| | Tìm mật khẩu, nội dung, tên tệp, khóa trong CSDL, blob và log | Không tìm thấy |
| | Blob bị sửa 1 bit, đảo khối, cắt khối, tráo | Báo lỗi, không để lại tệp |
| Giới hạn truy cập (6 ca) | Link hết hạn | `410`, sau khi dọn là `404` |
| | 20 yêu cầu đồng thời, giới hạn 3 lượt | Đúng 3 yêu cầu thành công |
| | Link yêu cầu đăng nhập, người mở chưa đăng nhập | Bị chặn, không mất lượt |
| Đầu-cuối (4 ca) | Server chuyển thư cho người thứ ba | Không đọc được |
| | Server tráo khóa công khai | Client dừng và cảnh báo |
| | Gửi hai lần cùng ghi chú | Khóa tạm khác nhau |

### 5.3. Nhận xét từ kết quả thực thi thực tế

- **Tỷ lệ đạt:** 51/51 ca của TV4 và 167/167 ca của cả nhóm đều đạt trên Windows, ở cả bản Debug và Release.
- **Thời gian chạy:** phần lớn thời gian nằm ở `test_D2_CLI` và `test_e2e_app`, vì mỗi lần đăng ký, đăng nhập hoặc mở khóa đều chạy Argon2id thật (`64 MiB`, 3 vòng) ở bản Debug không tối ưu hóa.
- **Chất lượng bộ kiểm thử đầu-cuối:** TV4 cố ý chèn lần lượt bảy lỗi vào chương trình rồi chạy lại. Cả bảy lỗi đều bị phát hiện.
- **Đối chiếu yêu cầu mục 2.1 của đề:** cả bốn nhóm (xác thực, mã hóa/giải mã, giới hạn truy cập, mã hóa đầu-cuối) đều có kiểm thử ở mức hàm và mức chương trình thật.
- **Phần chưa được kiểm thử tự động:** nhập mật khẩu ẩn ký tự bằng bàn phím và câu hỏi xác nhận fingerprint trên terminal; chạy client và server trên hai máy khác nhau; fuzzing. Kết quả đầy đủ ở trên là của Windows.

---

## Chương 6. Cải tiến tương lai và giới hạn đã biết (tổng hợp toàn nhóm)

> Mục này tổng hợp cho cả nhóm. Bổ sung ý của TV1 và TV3 khi nhận được bản của họ; phần chi tiết của TV2 nằm trong `bao-cao-tv2.md`.

| Hạng mục | Giới hạn hiện tại | Hướng cải tiến |
|---|---|---|
| **Đường truyền** | Dùng HTTP, chỉ an toàn trên cùng một máy | Bắt buộc TLS khi chạy qua mạng |
| **Xác thực người gửi** | Server có thể sửa tên người gửi mà người nhận không biết | Thêm chữ ký Ed25519 hoặc trao đổi khóa có gắn danh tính người gửi |
| **Bí mật chuyển tiếp** | Lộ khóa riêng dài hạn của người nhận thì mở được các gói cũ | Dùng khóa trước một lần (prekey) như giao thức X3DH |
| **Thay khóa** | Chưa có lệnh đổi cặp khóa X25519 | Thêm lệnh đổi khóa và thông báo cho người đã ghim khóa cũ |
| **Đối chiếu fingerprint** | Phải đọc chuỗi 64 chữ số | Mã QR hoặc chuỗi từ dễ đọc |
| **Phiên đăng nhập** | `logout` chỉ xóa phiên tại máy, token còn hiệu lực đến khi hết hạn | Danh sách thu hồi, hoặc token ngắn hạn kèm token làm mới |
| **Mật khẩu** | Chưa có đổi hoặc khôi phục mật khẩu; chưa chuẩn hóa Unicode | Bọc lại `UK` khi đổi mật khẩu; mã khôi phục ngoại tuyến; chuẩn hóa NFC/NFKC |
| **Dò tài khoản** | Đăng ký vẫn báo trùng tên | Giới hạn tần suất yêu cầu |
| **Hộp thư** | Chưa xóa được từng thư; danh sách chưa phân trang | Thêm lệnh xóa thư và phân trang |
| **Thu hồi** | Không thu hồi được tệp người nhận đã tải; khóa ghi chú không đổi sau khi hủy link | Mã hóa lại ghi chú bằng khóa mới khi chủ ghi chú yêu cầu |
| **Dữ liệu hết hạn** | Chỉ link có thời hạn, ghi chú thì không | Cho phép đặt thời hạn cho ghi chú và thư |
| **Bí mật server** | Chưa thay được `SERVER_PEPPER` khi đã có tài khoản | Gắn phiên bản cho pepper |
| **Kiểm thử** | Chưa chạy tự động trên nhiều hệ điều hành, chưa có fuzzing | CI trên Windows, Linux và macOS; fuzzing các bộ đọc định dạng |
| **Giao diện** | Chỉ có dòng lệnh | Giao diện đồ họa hoặc web |

---

## Tài liệu tham khảo (phần TV4)

1. RFC 7748, *Elliptic Curves for Security* (X25519).
2. RFC 5869, *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*.
3. RFC 4648, *The Base16, Base32, and Base64 Data Encodings*.
4. NIST SP 800-38D, *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*.
5. FIPS 180-4, *Secure Hash Standard*.
6. OWASP, *Secure Coding Practices*.
7. Tài liệu chính thức của OpenSSL 3.5, SQLite, cpp-httplib, nlohmann-json và GoogleTest.
