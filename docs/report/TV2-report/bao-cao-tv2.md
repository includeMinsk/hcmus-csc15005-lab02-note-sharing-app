# Báo cáo Lab02 — Phần của TV2 (`B1`, `B2`, `A3`)

> Bản nháp dùng để TV4 ghép trực tiếp vào báo cáo PDF cuối cùng.
> **Lưu ý khi xuất PDF:** các khối `mermaid` bên dưới dùng để **xuất thành hình ảnh** (PNG/SVG) rồi chèn vào báo cáo; không dán nguyên văn mã Mermaid hay bất kỳ đoạn mã nguồn nào vào PDF.

---

## Chương 2. Thiết kế và kiến trúc (phần TV2)

### 2.2. Đánh giá tính đạt chuẩn của thư viện và thuật toán (phần `B1`, `A3`)

Thay vì tự cài đặt các sơ đồ mật mã từ đầu, toàn bộ các phép toán mật mã phía client và server được bọc qua thư viện `crypto` dựa trên **OpenSSL 3.5.10**, kết hợp **CLI11 2.7.2** cho giao diện dòng lệnh. Bảng dưới đây tổng hợp cơ sở tiêu chuẩn và các lưu ý sử dụng an toàn cho những thư viện/thuật toán thuộc phần TV2 phụ trách:

| Thành phần / Thuật toán | Tiêu chuẩn / Khuyến nghị | Lý do lựa chọn | Lưu ý cấu hình & sử dụng an toàn |
|---|---|---|---|
| **OpenSSL 3.5.10** (`EVP` API) | Thư viện mật mã công nghiệp phổ biến, hỗ trợ `Argon2id` từ bản 3.2 | Dùng API bậc cao `EVP_CIPHER_CTX` và `EVP_KDF` hiện đại, tránh các API cấp thấp đã lỗi thời | Mọi khóa/tài liệu nhạy cảm tự động xóa qua `OPENSSL_cleanse`; không để header OpenSSL lộ ra ngoài tầng `crypto` |
| **AES-256-GCM** | **NIST SP 800-38D** (AEAD) | Đồng thời đảm bảo tính bí mật và tính toàn vẹn/xác thực (khắc phục điểm yếu của ECB/CBC không có MAC và tránh lỗi padding oracle) | Độ dài khóa 256 bit, nonce 96 bit (12 byte) **không bao giờ lặp lại** trên cùng một khóa, tag xác thực 128 bit (16 byte); xóa ngay bản rõ tạm nếu xác thực tag thất bại |
| **Argon2id** | **RFC 9106** (thắng giải PHC) | Chống tấn công vét cạn bằng GPU/ASIC (tốn bộ nhớ) và giảm rủi ro tấn công kênh kề (lai giữa Argon2d và Argon2i) | Client dùng `64 MiB`, `3` vòng, `1` luồng (vượt mức khuyến nghị tối thiểu); salt ngẫu nhiên ≥ 16 byte; kiểm tra khoảng tham số server trả về để chặn hạ cấp hoặc làm treo máy |
| **HKDF-SHA256** | **RFC 5869** | Dẫn xuất nhiều khóa độc lập từ một bí mật gốc với ngữ cảnh tách biệt rõ ràng | Phân tách domain bằng tham số `info` (`"auth"`, `"kek"`, `"NoteShare/e2e/v1"`); đầu ra 32 byte |
| **X25519** | **RFC 7748** | Trao đổi khóa đường cong elliptic tốc độ cao, hằng thời gian, không đòi hỏi chọn tham số nguy hiểm | Luôn từ chối khóa công khai là điểm bậc thấp (khi bí mật chung toàn bit `0`) |
| **CSPRNG** (`RAND_bytes`) | Bộ sinh số ngẫu nhiên mật mã của OpenSSL | Sinh salt, `user_id`, `note_id`, `UK`, `NK`, tiền tố nonce và nonce ngẫu nhiên | Kiểm tra giá trị trả về thành công và chặn yêu cầu độ dài vượt `INT_MAX` trước khi ép kiểu |
| **Base64URL (không đệm)** | **RFC 4648** (mục 5) | An toàn khi nhúng vào JSON, đường dẫn và fragment URL (thay `+`/`/` bằng `-`/`_`, bỏ `=`) | Giải mã chặt: từ chối ký tự lạ, dấu đệm `=` và mọi bit dư khác `0` để chỉ chấp nhận biểu diễn chính tắc (canonical) |
| **CLI11 2.7.2** | Thư viện phân tích dòng lệnh C++17 phổ biến | Hỗ trợ subcommand rõ ràng, kiểm tra đối số chặt, giữ đúng chuỗi UTF-8 (tên tệp tiếng Việt) trên Windows | Không bao giờ truyền mật khẩu qua đối số dòng lệnh; hỗ trợ dấu `--` cho dữ liệu cũ bắt đầu bằng `-` |

---

### 2.3. Thiết kế mật mã phía client (`B1`, `B2`)

#### 2.3.1. Kiến trúc thư viện `crypto` độc lập (`B1`)

Thư viện `crypto` đóng vai trò lớp trừu tượng bảo mật duy nhất cho cả `client` và `server`. Thiết kế tuân theo 3 nguyên tắc:

1. **Cô lập phụ thuộc OpenSSL:** Các tệp giao diện công khai (`types.h`, `primitives.h`, `chunked.h`, `keywrap.h`, `account.h`, `e2e.h`) không bao giờ nạp header của OpenSSL. Phần còn lại của hệ thống chỉ tương tác thông qua các kiểu dữ liệu chuẩn và ngoại lệ thống nhất.
2. **Quản lý kiểu dữ liệu và vùng nhớ nhạy cảm:**
   - `ByteView`: góc nhìn chỉ đọc, không sở hữu vùng nhớ (thay thế `std::span` vốn chưa có trong C++17).
   - `Bytes`: mảng byte thông thường dành cho dữ liệu công khai hoặc bản mã.
   - `SecureBytes`: vùng nhớ dành riêng cho dữ liệu bí mật (`MK`, `auth_key`, `KEK`, `UK`, `NK`, khóa riêng `X25519`, bí mật chung, khóa phiên). Lớp này **cấm sao chép ngầm** (chỉ cho phép di chuyển quyền sở hữu; nếu cần bản sao phải gọi tường minh thao tác nhân bản) và **tự động ghi đè vùng nhớ bằng `OPENSSL_cleanse`** khi đối tượng bị hủy hoặc gọi xóa sớm.
3. **Báo lỗi thống nhất và an toàn:** Mọi lỗi mật mã đều ném ngoại lệ `crypto::Error` kèm mã lỗi phân loại rõ (`InvalidArgument`, `RandomFailed`, `KdfFailed`, `AuthFailed`, `MalformedData`, `UnsupportedVersion`, `InternalError`). Thư viện không bao giờ ghi mật khẩu, khóa hay bản rõ vào log/thông báo lỗi.

Các phép bọc AEAD một lần được tách thành hai lớp:
- Cặp hàm cơ bản yêu cầu caller truyền nonce 12 byte tường minh (chỉ dùng cho các tầng như mã hóa theo khối tự quản lý bộ đếm).
- Cặp hàm tiện ích `seal`/`open` (và `open_secure` cho dữ liệu bí mật) **tự sinh nonce ngẫu nhiên 12 byte** và ghép phía trước theo dạng `nonce(12) || ciphertext || tag(16)`. Thiết kế này loại bỏ hoàn toàn nguy cơ caller vô tình tái sử dụng nonce khi mã hóa tên tệp hay bọc khóa.

#### 2.3.2. Cây phân cấp khóa phía client (`B2`)

Để đáp ứng mô hình đe dọa *"server không đáng tin"*, client thiết lập hệ thống phân cấp khóa 4 tầng thay vì gửi trực tiếp mật khẩu hay dùng chung một khóa cho mọi mục đích:

| Khóa | Nguồn gốc | Kích thước | Mục đích | Có rời khỏi client? |
|---|---|---|---|---|
| **Mật khẩu** | Người dùng nhập | Biến đổi | Đầu vào gốc | **Không** |
| **`MK`** (Master Key) | `Argon2id(mật khẩu, salt, 64 MiB, t=3, p=1)` | 32 byte | Khóa gốc dẫn xuất hai khóa con | **Không** |
| **`auth_key`** | `HKDF-SHA256(MK, rỗng, "auth")` | 32 byte | Chứng minh đăng nhập với server | **Có** (server băm lại bằng Argon2id + pepper) |
| **`KEK`** | `HKDF-SHA256(MK, rỗng, "kek")` | 32 byte | Bọc và mở khóa `UK` | **Không** |
| **`UK`** (User Key) | CSPRNG ngẫu nhiên khi đăng ký | 32 byte | Khóa kho bọc khóa riêng `X25519` và mọi `NK` | Chỉ ở dạng **đã bọc** (`wrapped_uk`) |
| **Khóa riêng `X25519`** | Sinh ngẫu nhiên khi đăng ký | 32 byte | Giải mã gói chia sẻ E2E | Chỉ ở dạng **đã bọc** (`wrapped_private_key`) |
| **`NK`** (Note Key) | CSPRNG ngẫu nhiên **cho từng ghi chú** | 32 byte | Mã hóa nội dung & tên tệp ghi chú | Chỉ ở dạng **đã bọc**, hoặc nằm sau dấu `#` trong URL chia sẻ |

Hai quyết định thiết kế trọng tâm trong cây khóa:
- **Tách biệt `auth_key` và `KEK` bằng HKDF:** Do hai khóa sử dụng hai nhãn `info` khác nhau (`"auth"` và `"kek"`), ngay cả khi server nắm `auth_key` và `salt`, server vẫn không thể suy ngược ra `MK` hay `KEK` để giải mã dữ liệu.
- **Bổ sung tầng trung gian `UK`:** Toàn bộ `NK` và khóa riêng `X25519` được bọc bởi `UK` (thay vì bọc trực tiếp bởi `KEK`). Nhờ vậy, khi cần đổi mật khẩu về sau, client chỉ cần dẫn xuất `KEK` mới và bọc lại duy nhất một khối `UK` 60 byte mà không phải tải về hay mã hóa lại hàng loạt ghi chú.

Ngoài ra, theo quy ước đồng bộ của nhóm, các định danh `user_id`, `note_id`, `msg_id` đều dài 16 byte ngẫu nhiên (mã hóa `base64url` không đệm thành đúng **22 ký tự**) và do **client tự sinh trước** để có sẵn giá trị đưa vào `AAD` khi bọc khóa.

> **Hình 2 (Sơ đồ cây phân cấp khóa — xuất ảnh từ Mermaid trước khi đưa vào PDF):**

```mermaid
flowchart TD
    PW["Mật khẩu người dùng"] -->|"Argon2id (salt 16B, 64 MiB, t=3, p=1)"| MK["MK (32B) - không rời client"]
    MK -->|"HKDF-SHA256, info='auth'"| AK["auth_key (32B) - gửi server để xác thực"]
    MK -->|"HKDF-SHA256, info='kek'"| KEK["KEK (32B) - không rời client"]
    KEK -->|"wrap_key (purpose='uk', id=user_id)"| WUK["wrapped_uk (60B) - lưu trên server"]
    WUK -.->|"mở khi nhập mật khẩu"| UK["UK (32B) - khóa kho trong RAM"]
    UK -->|"wrap_key (purpose='x25519', id=user_id)"| WSK["wrapped_private_key (60B) - lưu trên server"]
    UK -->|"wrap_key (purpose='nk', id=note_id)"| WNK["wrapped_nk (60B) - lưu theo từng ghi chú"]
    NK["NK (32B, riêng từng ghi chú)"] --> ENC["Mã hóa nội dung (Chunked) & tên tệp"]
    WSK -.-> SK["Khóa riêng X25519 (32B) - E2EE"]
    SK --> PK["Khóa công khai X25519 (32B) - công khai"]
```

#### 2.3.3. Định dạng bọc khóa (`KeyWrap`)

Tất cả các thao tác bọc khóa trong hệ thống (`B2` cho `UK`, khóa riêng `X25519`, `NK`; và `D1` cho `NK` trong gói E2E) đều đi qua cùng một giao thức `wrap_key`/`unwrap_key` dựa trên `seal`/`open_secure`:

- **Cấu trúc nhị phân (60 byte cho mọi khóa 32 byte, tương đương 80 ký tự `base64url`):**
  `nonce (12 byte) || ciphertext (32 byte) || tag (16 byte)`.
- **Cấu trúc dữ liệu xác thực kèm (`AAD`):**
  `"NoteShare/keywrap/v1" || 0x00 || nhãn_mục_đích || 0x00 || object_id`.
- **4 nhãn mục đích cố định** phân tách ngữ cảnh bằng byte phân cách `0x00`:
  - `"uk"`: `KEK` bọc `UK` (`object_id = user_id`).
  - `"x25519"`: `UK` bọc khóa riêng `X25519` (`object_id = user_id`).
  - `"nk"`: `UK` bọc `NK` (`object_id = note_id`).
  - `"nk-e2e"`: `session_key` bọc `NK` trong gói E2E (`object_id = msg_id`).

Nhờ `AAD` ràng buộc chặt cả mục đích lẫn định danh đối tượng, một khối khóa bọc hợp lệ không thể bị server đánh tráo sang ghi chú khác, tài khoản khác, hay ngữ cảnh khác (mọi hành vi tráo đổi đều dẫn đến lỗi `AuthFailed`).

#### 2.3.4. Định dạng mã hóa ghi chú theo khối (`Chunked AES-256-GCM`)

Do ghi chú có thể là tệp nhị phân lớn (`.pdf`, `.docx`, ... tới 50 MiB), hệ thống không dùng AES-GCM một lần trên toàn bộ tệp mà chia thành nhiều khối độc lập (mặc định và tối đa `64 KiB` mỗi khối). Cách thiết kế này vừa giữ bộ nhớ xử lý nhỏ, vừa cho phép xác thực từng khối mà không cần chờ nạp cả tệp vào RAM:

- **Cấu trúc tệp mã hóa:** `[Header 17 byte][Khối 0][Khối 1]...[Khối cuối]`
- **Header (17 byte):** mã nhận dạng `"NOTE"` (4 byte) | phiên bản định dạng = `1` (1 byte) | kích thước khối dạng số nguyên 32 bit big-endian (4 byte, trong khoảng `1..65536`) | tiền tố nonce ngẫu nhiên `nonce_prefix` (8 byte).
- **Mỗi khối `i` (`i = 0, 1, ..., ≤ 2³² - 1`):** gồm `ciphertext (≤ chunk_size)` nối tiếp `tag (16 byte)`. Mọi khối không phải khối cuối bắt buộc có đúng `chunk_size` byte bản rõ; khối cuối có từ `0` đến `chunk_size` byte (tệp rỗng được mã hóa thành đúng **một khối cuối rỗng** có `tag` 16 byte).
- **Nonce của khối `i` (12 byte):** `nonce_prefix (8 byte) || i (4 byte big-endian)`. Vì mỗi tệp sinh `nonce_prefix` ngẫu nhiên mới và chỉ số `i` tăng đơn điệu không trùng lặp, nonce không bao giờ bị lặp lại trên cùng một `NK`.
- **AAD của khối `i` (22 byte):** `header (17 byte) || i (4 byte big-endian) || last_flag (1 byte: 0x00 hoặc 0x01)`.

Ràng buộc `header`, chỉ số khối `i` và cờ khối cuối `last_flag` trong `AAD` ngăn chặn đồng thời 4 kiểu tấn công toàn vẹn: **sửa đổi bất kỳ byte nào**, **đảo thứ tự khối**, **ghép khối từ tệp khác** (do khác `nonce_prefix` trong `header`), và **cắt bớt hoặc nối thêm khối cuối** (do cờ `last_flag` không khớp).

> **Hình 3 (Sơ đồ định dạng nhị phân `KeyWrap` và `Chunked AES-256-GCM` — xuất ảnh từ Mermaid trước khi đưa vào PDF):**

```mermaid
flowchart TB
    subgraph KW["Gói KeyWrap (60 byte = 80 ký tự base64url)"]
        direction LR
        K1["Nonce ngẫu nhiên<br/>(12 byte)"] --> K2["Ciphertext khóa<br/>(32 byte)"] --> K3["GCM Tag<br/>(16 byte)"]
    end

    subgraph KWAAD["AAD của KeyWrap"]
        direction LR
        A1["'NoteShare/keywrap/v1'"] --> A2["0x00"] --> A3["purpose<br/>(uk / x25519 / nk / nk-e2e)"] --> A4["0x00"] --> A5["object_id<br/>(22 ký tự)"]
    end

    subgraph CF["Tệp mã hóa Chunked AES-256-GCM"]
        direction LR
        H["Header (17B)<br/>'NOTE' | ver=1 | chunk_size(4B) | nonce_prefix(8B)"] --> C0["Khối 0<br/>ct(64 KiB) || tag(16B)"] --> CD["..."] --> CL["Khối cuối i<br/>ct(0..64 KiB) || tag(16B)"]
    end

    subgraph CPARAM["Tham số bảo vệ cho từng khối i"]
        direction LR
        N["Nonce (12B) = nonce_prefix(8B) || i(4B BE)"]
        CA["AAD (22B) = Header(17B) || i(4B BE) || last_flag(0x00/0x01)"]
    end

    KW -.->|"xác thực bởi"| KWAAD
    CF -.->|"xác thực từng khối bằng"| CPARAM
```

---

### 2.4. Thiết kế giao diện dòng lệnh và quản lý phiên (`A3`)

#### 2.4.1. Kiến trúc CLI và cấu hình môi trường

Ứng dụng client được tổ chức theo mô hình module hóa quanh `CLI11`: khung chính (`main.cpp`) khởi tạo ứng dụng, chuẩn hóa đối số sang UTF-8 trên Windows (bảo toàn tên tệp tiếng Việt có dấu), và đăng ký 4 nhóm lệnh độc lập (thông tin thư viện, xác thực `A3`, ghi chú/chia sẻ `C1–C2`, đầu-cuối `D2`). Nhóm lệnh xác thực gồm `register`, `login`, `whoami`, `logout` và lệnh kiểm tra `info`.

Các tham số kết nối tuân theo nguyên tắc ưu tiên rõ ràng:
- **Địa chỉ server:** cờ `--server` → biến môi trường `LAB02_SERVER` → mặc định `http://127.0.0.1:8080`. Client **từ chối các giao thức khác `http://`** ở phiên bản demo cục bộ để tránh hiểu nhầm về bảo mật truyền tải.
- **Thư mục lưu phiên:** `$LAB02_HOME/session.json` → mặc định `~/.lab02/session.json` (Linux/macOS) hoặc `%APPDATA%\lab02\session.json` (Windows).

#### 2.4.2. Cơ chế nhập mật khẩu và phòng vệ phía client

1. **Không nhận mật khẩu qua đối số dòng lệnh:** Tránh nguy cơ lộ mật khẩu trong lịch sử shell và danh sách tiến trình hệ điều hành.
2. **Thứ tự nguồn nhập mật khẩu:** biến môi trường `LAB02_PASSWORD` (phục vụ kịch bản tự động và kiểm thử) → nhập trực tiếp từ terminal với chế độ tắt hiển thị ký tự → đọc một dòng từ stdin khi đầu vào bị pipe. Mật khẩu đăng ký yêu cầu tối thiểu `8` ký tự và nhập lại hai lần để tránh gõ nhầm; giá trị mật khẩu giữ trong lớp `SecretString` tự xóa bộ nhớ khi kết thúc.
3. **Chống tấn công hạ cấp (downgrade) và DoS từ server:** trước khi chạy `Argon2id` lúc đăng nhập hoặc mở khóa, client luôn gọi kiểm tra khoảng tham số `validate_kdf_params` đối với giá trị `kdf_m_kib`, `kdf_t`, `kdf_p` do server trả về (bộ nhớ trong khoảng `64 MiB .. 1 GiB`, số vòng `3 .. 16`, số luồng `1 .. 8`). Nếu server độc hại hạ tham số xuống yếu hoặc đẩy lên quá lớn để làm treo máy, client từ chối ngay trước khi tính toán.

#### 2.4.3. Thiết kế tệp phiên `session.json`

Tệp phiên giúp người dùng không phải đăng nhập lại ở từng lệnh quản lý ghi chú/chia sẻ, nhưng được thiết kế theo nguyên tắc **không lưu trữ khóa dạng rõ trên đĩa**:

- **Dữ liệu lưu trong `session.json`:** phiên bản (`version = 1`), `server`, `username`, `user_id`, JWT `token`, `salt`, tham số KDF (`kdf_m_kib`, `kdf_t`, `kdf_p`), và hai khối khóa đã bọc (`wrapped_uk`, `wrapped_private_key`).
- **Dữ liệu tuyệt đối không lưu:** mật khẩu, `MK`, `auth_key`, `KEK`, `UK`, khóa riêng `X25519` rõ hay bất kỳ `NK` nào. Mỗi lệnh cần thao tác mật mã sẽ hỏi lại mật khẩu để mở khóa tạm thời trong RAM và xóa ngay khi xong lệnh.
- **Bảo vệ quyền truy cập và ghi nguyên tử:** thư mục mới được tạo với quyền `0700`; tệp phiên được tạo qua tệp tạm rỗng `session.json.tmp`, **gán quyền chỉ chủ sở hữu đọc/ghi (`0600` trên POSIX) trước khi ghi token vào**, đồng bộ xuống đĩa rồi mới đổi tên (rename) đè lên `session.json`. Khi đọc, nếu tệp bị hỏng hoặc thiếu trường, client báo lỗi rõ thay vì bỏ qua.
- **Giới hạn hết hạn:** lệnh `whoami` và kiểm tra trước khi gọi API tự đọc trường `exp` trong JWT để báo phiên đã hết hạn ngay tại máy người dùng. Lệnh `logout` xóa tệp `session.json` cục bộ (token cũ vẫn có hiệu lực trên server đến khi hết `exp` vì chưa cài cơ chế thu hồi phía server).

> **Hình 4b (Lưu đồ quản lý phiên & mở khóa cục bộ `A3` — xuất ảnh từ Mermaid trước khi đưa vào PDF):**

```mermaid
flowchart TD
    S["Người dùng chạy lệnh cần khóa<br/>(vd: upload / download / share / send)"] --> L["Đọc session.json"]
    L --> C1{"Tệp tồn tại &<br/>hợp lệ?"}
    C1 -- "Không / hỏng" --> E1["Báo lỗi, yêu cầu<br/>đăng nhập lại"]
    C1 -- "Có" --> C2{"JWT chưa hết hạn<br/>(kiểm tra exp)?"}
    C2 -- "Hết hạn" --> E1
    C2 -- "Còn hạn" --> P["Hỏi mật khẩu<br/>(LAB02_PASSWORD / ẩn ký tự / pipe)"]
    P --> KDF{"Kiểm tra khoảng<br/>tham số KDF"}
    KDF -- "Ngoài khoảng<br/>(hạ cấp / quá lớn)" --> E2["Từ chối thực thi<br/>(chặn downgrade/DoS)"]
    KDF -- "Hợp lệ" --> D["Argon2id + HKDF<br/>tính KEK trong RAM"]
    D --> U["unwrap_key mở UK,<br/>sau đó mở khóa riêng X25519"]
    U --> OK{"Xác thực<br/>GCM Tag?"}
    OK -- "Sai mật khẩu /<br/>dữ liệu bị sửa" --> E3["Xóa vùng nhớ tạm,<br/>báo lỗi AuthFailed"]
    OK -- "Thành công" --> RUN["Thực hiện nghiệp vụ<br/>với khóa trong RAM"]
    RUN --> W["Hủy SecureBytes:<br/>OPENSSL_cleanse toàn bộ khóa"]
```

---

## Chương 3. Chi tiết cài đặt — Kỹ thuật và tối ưu (phần TV2)

Chương này trình bày các kỹ thuật tối ưu và biện pháp lập trình an toàn chính đã áp dụng trong các module `B1`, `B2` và `A3`, kèm lý do thiết kế và hiệu quả thực tiễn.

### 3.1. Bảng tổng hợp các kỹ thuật và hiệu quả thực tiễn

| Kỹ thuật / Tối ưu | Module | Lý do áp dụng | Kết quả thực tiễn |
|---|---|---|---|
| **Mã hóa/giải mã theo luồng (`64 KiB` chunk)** | `B1` (`chunked`) | Hỗ trợ tệp lớn tới `50 MiB` mà không nạp toàn bộ dữ liệu vào RAM | Đệm dữ liệu giảm từ `50 MiB` xuống `64 KiB` (tiết kiệm **~99,88%** RAM đệm); overhead định dạng chỉ **0,024%** trên tệp `50 MiB` |
| **Xóa ngay từng khối bản rõ sau khi ghi luồng** | `B1` (`chunked`) | Giảm thời gian bản rõ tồn tại trong bộ nhớ khi giải mã tệp lớn | Mỗi khối `64 KiB` được ghi đè bằng `OPENSSL_cleanse` ngay sau khi đẩy ra luồng xuất |
| **Xóa vùng nhớ bản rõ chưa xác thực khi `AuthFailed`** | `B1` (`aead`) | `EVP_DecryptUpdate` ghi bản rõ ra bộ đệm *trước* bước kiểm tra tag cuối | Nếu sai khóa/sai AAD/bị sửa byte, toàn bộ bản rõ tạm đều bị xóa sạch trước khi ném lỗi |
| **Bọc `SecureBytes` / `SecretString` cấm sao chép ngầm** | `B1`, `A3` | Ngăn khóa bí mật hoặc mật khẩu bị nhân bản ngoài ý muốn khi truyền hàm | Chỉ cho phép di chuyển quyền sở hữu (`move`); tự động gọi `OPENSSL_cleanse` khi hủy hoặc thoát phạm vi |
| **Giải mã `base64url` chính tắc một lượt** | `B1` (`util`) | Chặn biểu diễn trùng lặp (non-canonical) mà không tốn chi phí mã hóa ngược | Kiểm tra trực tiếp các bit dư cuối bằng `0` ngay trong vòng lặp giải mã; từ chối ký tự lạ và dấu `=` |
| **So sánh hằng thời gian & chặn điểm bậc thấp 2 lớp** | `B1` (`util`, `x25519`) | Giảm nguy cơ tấn công kênh kề thời gian và khóa công khai độc hại | Dùng `CRYPTO_memcmp` khi so sánh giá trị nhạy cảm; ngoài kiểm tra của OpenSSL còn kiểm tra OR toàn bộ 32 byte bí mật chung khác `0` |
| **Sinh `object_id` tránh ký tự `-` ở đầu** | `B2` (`account`) | Tránh lỗi bộ phân tích dòng lệnh `CLI11` hiểu nhầm ID là cờ tùy chọn | Trung bình chỉ **1,016 lần** lấy mẫu, giữ lại **~127,98 bit** entropy (chỉ mất `0,023` bit) |
| **Ghi tệp phiên nguyên tử với thứ tự quyền trước dữ liệu** | `A3` (`session_store`) | Ngăn tiến trình khác đọc trộm JWT trong khoảnh khắc tệp vừa tạo, và tránh hỏng tệp nếu mất điện/crash | Tạo tệp tạm rỗng, đặt quyền `0600` (thư mục mới `0700`) **trước** khi ghi JWT, đồng bộ đĩa rồi mới đổi tên nguyên tử |

---

### 3.2. Phân tích chi tiết các kỹ thuật nổi bật

#### 3.2.1. Mã hóa và giải mã theo luồng với khối `64 KiB` (`B1`)

Thay vì cấp phát bộ đệm bằng toàn bộ kích thước tệp (ví dụ `50 MiB` bản rõ + `50 MiB` bản mã khi mã hóa một lượt), `encrypt_stream` chỉ dùng một vùng nhớ `SecureBytes` kích thước cố định **`64 KiB`**, còn `decrypt_stream` chỉ dùng một bộ đệm bản mã kích thước `64 KiB + 16 byte = 65.552 byte`. Với tệp `50 MiB`, dung lượng đệm giảm khoảng **99,88%** so với cách đọc trọn tệp vào RAM.

Để biết chính xác khối hiện tại có phải là khối cuối (phục vụ gắn cờ `last_flag = 0x01` vào `AAD`) mà không phải đọc trước cả khối thứ hai, luồng sử dụng thao tác **xem trước một byte** (`peek`) ngay sau khi đọc đầy khối hiện tại. Cách làm này vừa xử lý đúng trường hợp tệp rỗng (vẫn sinh ra đúng 1 khối cuối có tag `16` byte) vừa xử lý chính xác trường hợp kích thước tệp là bội số chẵn của `64 KiB`.

Về chi phí dung lượng bổ sung (overhead) của định dạng `Chunked AES-256-GCM`:

| Kích thước tệp gốc | Số khối (`64 KiB`/khối) | Overhead (`Header 17B + Tag 16B × số khối`) | Tỷ lệ tăng dung lượng |
|---|---|---|---|
| `1 MiB` (`1.048.576 B`) | `16` | `273 byte` | **0,026%** |
| `10 MiB` (`10.485.760 B`) | `160` | `2.577 byte` | **0,025%** |
| `50 MiB` (`52.428.800 B`) | `800` | `12.817 byte` | **0,024%** |

*(Ghi chú: các con số dung lượng và RAM đệm trên được tính trực tiếp từ định dạng và kích thước bộ đệm cố định trong cài đặt; nhờ overhead chỉ ~`12,5 KiB` cho tệp `50 MiB`, server đặt trần payload `51 MiB` là đủ dư dả cho cả header lẫn tag.)*

#### 3.2.2. Quản lý vòng đời bộ nhớ nhạy cảm và dọn lỗi an toàn (`B1`, `A3`)

Khi dùng `OpenSSL EVP`, hai rủi ro bộ nhớ phổ biến là trình biên dịch tối ưu hóa bỏ qua thao tác xóa bộ đệm (`memset` cuối hàm), và bản rõ chưa xác thực bị sót lại nếu kiểm tra GCM tag thất bại. Nhóm xử lý triệt để bằng ba lớp bảo vệ:

1. **Xóa chống tối ưu hóa:** mọi thao tác xóa vùng nhớ nhạy cảm đều đi qua `OPENSSL_cleanse` (bên trong `SecureBytes` cho khóa nhị phân, `SecretString` cho mật khẩu, và gọi trực tiếp sau khi ghi mỗi khối giải mã trong `decrypt_stream`).
2. **Dọn bản rõ khi giải mã lỗi:** hàm giải mã nội bộ `aead_decrypt_raw` bắt mọi ngoại lệ phát sinh (đặc biệt khi `EVP_DecryptFinal_ex` báo sai tag `AuthFailed`) và xóa sạch vùng đệm đầu ra trước khi ném lại ngoại lệ cho tầng gọi. Nhờ đó, ngay cả khi dữ liệu bị giả mạo, ứng dụng không bao giờ để rò rỉ dữ liệu chưa xác thực trong RAM.
3. **Đóng gói quyền sở hữu chặt:** `SecureBytes` và `SecretString` vô hiệu hóa hàm sao chép, buộc luồng xử lý chỉ di chuyển (`move`) vùng nhớ khóa. Kết quả trung gian như `MK` khi dẫn xuất khóa đăng nhập tự động được xóa ngay khi hàm kết thúc phạm vi, không cần caller nhớ giải phóng thủ công.

#### 3.2.3. Tối ưu kiểm soát `object_id` và tương thích CLI (`B2`)

Bảng mã `base64url` chứa ký tự `-` ở chỉ số `62`. Với ID ngẫu nhiên `16 byte` (`22` ký tự), xác suất một ID bắt đầu bằng `-` là `1/64` (~1,56%), khiến bộ phân tích đối số `CLI11` hiểu nhầm ID đó là cờ tùy chọn. Thay vì đổi định dạng mã hóa (gây lệch chuẩn với server và `AAD` cũ), hàm `new_object_id()` chỉ lấy mẫu lại khi ký tự đầu tiên bằng `'-'` (giới hạn tối đa `100` lần lặp để tránh treo nếu CSPRNG lỗi).

Do chỉ loại bỏ đúng `1` trong `64` giá trị của ký tự đầu tiên, các ID hợp lệ còn lại vẫn phân phối hoàn toàn đều:
- Số lần gọi CSPRNG trung bình mỗi ID: `64 / 63 ≈ 1,016` lần (gần như không tăng chi phí).
- Entropy bị giảm: $\log_2(64/63) \approx 0{,}023$ bit, tức vẫn duy trì khoảng **127,98 bit** (tương đương độ an toàn ban đầu 128 bit).

#### 3.2.4. An toàn và tính nguyên tử khi lưu phiên cục bộ (`A3`)

Ở các hệ điều hành đa người dùng (đặc biệt POSIX), nếu ghi JWT ra tệp mới rồi mới hạ quyền đọc/ghi (`chmod 0600`), tồn tại một khoảng cửa sổ nhỏ (race window) mà tiến trình khác có thể đọc được token. Hàm lưu `session.json` xử lý theo đúng thứ tự an toàn: tạo thư mục mới với quyền `0700` → tạo tệp tạm `session.json.tmp` **rỗng** → đặt quyền `0600` trước → ghi nội dung JSON và ép đồng bộ (`flush`) → đổi tên đè lên `session.json`. Quy trình này vừa triệt tiêu cửa sổ lộ token, vừa đảm bảo tệp phiên cũ không bị hỏng giữa chừng nếu chương trình gặp sự cố lúc ghi.

Ngoài ra, client kiểm tra ngay các quy tắc hợp lệ cục bộ (tên người dùng, độ dài mật khẩu ≥ 8 ký tự, định dạng giao thức `http://`, thời hạn `exp` của JWT và khoảng tham số `Argon2id`) **trước khi** thực hiện kết nối mạng hoặc tính toán nặng. Nhờ đó giảm các yêu cầu dư thừa lên server và chặn sớm tấn công làm treo máy (DoS) qua tham số KDF bất thường.

---

## Chương 4. Thách thức và giải pháp (phần TV2)

Trong quá trình thiết kế và cài đặt các module `B1`, `B2`, `A3` (cũng như phối hợp rà soát với `A0`, `D1`), TV2 gặp và xử lý 7 vấn đề kỹ thuật và bảo mật chính dưới đây:

| STT | Vấn đề gặp phải | Module | Giải pháp áp dụng |
|---|---|---|---|
| 1 | `C++17` chưa có `std::span` và không muốn lộ header OpenSSL ra ngoài | `B1` | Tự xây dựng `ByteView` nhẹ không sở hữu vùng nhớ và tách kín toàn bộ header `<openssl/...>` trong tầng nguồn |
| 2 | Nguy cơ rò rỉ khóa/bản rõ và lỗi biên phát hiện trong đợt review chéo `A0–B1` | `B1` | Xóa vùng nhớ đầu ra khi sai tag GCM, chặn `fingerprint` sai kích thước, tách `badbit` khỏi `EOF`, kiểm tra trần `INT_MAX` cho `RAND_bytes` |
| 3 | Phân biệt ranh giới khối cuối & chống cắt/đảo/ghép khối trong mã hóa luồng | `B1` | Kết hợp `nonce_prefix + bộ đếm khối`, gắn `header`, chỉ số và cờ `last_flag` vào `AAD`, dùng kỹ thuật xem trước một byte (`peek`) |
| 4 | Lệch thứ tự sinh `object_id` với `AAD` của `KeyWrap` khi tích hợp với server | `B2` | Thống nhất client tự sinh `user_id`, `note_id`, `msg_id` (`22` ký tự `base64url`) trước khi bọc khóa và gửi lên server |
| 5 | `ID` bắt đầu bằng dấu `-` bị `CLI11` hiểu nhầm là tùy chọn dòng lệnh | `B2`, `A3` | Sửa `new_object_id()` lấy mẫu lại khi ký tự đầu là `'-'`, giữ tương thích ngược với ID cũ qua cú pháp `--` |
| 6 | Nhập mật khẩu ẩn ký tự và mã hóa tiếng Việt đa nền tảng | `A3` | Tách nhánh `termios` (POSIX) và `ReadConsoleW` + chuyển đổi `UTF-8` + `SecureZeroMemory` (Windows), ưu tiên `LAB02_PASSWORD` cho kiểm thử |
| 7 | Chưa chuẩn hóa Unicode mật khẩu & nguy cơ tấn công hạ cấp tham số KDF | `B2`, `A3` | Chặn sớm tham số KDF ngoài khoảng an toàn phía client; ghi nhận công khai giới hạn chưa chuẩn hóa NFC/NFKC và bổ sung test minh họa |

### 4.1. Cô lập phụ thuộc OpenSSL và thiếu `std::span` trong `C++17` (`B1`)

Dự án thống nhất chuẩn `C++17`, do đó chưa có sẵn kiểu `std::span` để truyền lát cắt byte mà không sao chép. Đồng thời, nếu các header công khai của thư viện `crypto` include trực tiếp OpenSSL, mọi module `client`, `server` và `test` sẽ bị phụ thuộc chặt vào API cấp thấp và dễ dùng sai.

- **Giải pháp:** Xây dựng kiểu `ByteView` gọn nhẹ chỉ lưu con trỏ chỉ đọc và độ dài, hỗ trợ chuyển đổi ngầm từ mảng byte thông thường, `SecureBytes` và chuỗi `std::string_view`. Toàn bộ mã nguồn OpenSSL (`EVP`, `OSSL_PARAM`, `RAND_bytes`, `OPENSSL_cleanse`) được đóng kín trong thư mục cài đặt nội bộ của `crypto`. Thiết kế này cũng giúp TV1, TV3 và TV4 bắt đầu viết code theo header `crypto` ngay từ ngày đầu mà không cần chờ hoàn tất toàn bộ phần cài đặt.

### 4.2. Các vấn đề lập trình an toàn phát hiện qua đợt rà soát `A0–B1` (`B1`)

Đợt review chéo do TV4 thực hiện trên nhánh cài đặt `B1` (`docs/check A0 - B1.md`) chỉ ra 4 điểm tinh tế có thể ảnh hưởng đến an toàn bộ nhớ và xử lý lỗi:

1. **Sót bản rõ chưa xác thực khi giải mã lỗi:** Hàm `EVP_DecryptUpdate` của OpenSSL ghi dữ liệu giải mã ra bộ đệm đầu ra trước khi `EVP_DecryptFinal_ex` xác minh tag GCM. Nếu sai khóa hoặc dữ liệu bị sửa, bộ đệm này vẫn tạm chứa byte chưa xác thực. **Cách giải quyết:** bao bọc bước giải mã để luôn gọi `OPENSSL_cleanse` xóa sạch bộ đệm đầu ra khi có bất kỳ ngoại lệ nào xảy ra.
2. **Nhầm lẫn đầu vào hàm `fingerprint`:** Nếu người gọi vô tình truyền chuỗi `base64url` (43 ký tự) thay vì khóa công khai thô (32 byte), hàm băm `SHA-256` vẫn chạy và tạo ra chuỗi vân tay sai. **Cách giải quyết:** kiểm tra bắt buộc kích thước đầu vào đúng `32` byte thô và ghi rõ trong tài liệu giao diện.
3. **Nhầm lỗi đọc đĩa vật lý với hết tệp (`EOF`) trong mã hóa luồng:** Khi luồng đầu vào phát sinh lỗi (`badbit`), số byte đọc được có thể bằng `0` giống `EOF`, khiến `encrypt_stream` vô tình kết thúc sớm và sinh ra một tệp mã hóa *"hợp lệ về cấu trúc nhưng bị cắt cụt nội dung"*. **Cách giải quyết:** kiểm tra trạng thái `badbit` sau cả thao tác đọc lẫn thao tác xem trước `peek` để ném lỗi `InternalError` ngay.
4. **Nguy cơ tràn kiểu khi gọi `RAND_bytes`:** Tham số độ dài của OpenSSL `RAND_bytes` có kiểu số nguyên có dấu (`int`). **Cách giải quyết:** kiểm tra chặn trước các yêu cầu vượt quá `INT_MAX` tương tự hàm AEAD.

Ngoài ra, trong quá trình review chéo `D1` của TV4, nhóm cũng thống nhất **một hằng số `info = "NoteShare/e2e/v1"` duy nhất** thay vì nhãn minh họa ngắn `"nk-e2e"` trong test ban đầu của `B1`, tránh lệch khóa phiên giữa đầu gửi và đầu nhận.

### 4.3. Ngăn tấn công cắt bớt, đảo thứ tự và ghép khối khi mã hóa luồng (`B1`)

Với tệp nhị phân lớn được mã hóa từng khối `64 KiB`, nếu chỉ mã hóa từng khối độc lập bằng AES-GCM thì kẻ tấn công (server) vẫn có thể xóa khối cuối, hoán đổi hai khối, hoặc chép khối từ ghi chú khác sang. Hơn nữa, trong luồng đọc tuần tự, tại thời điểm đang mã hóa khối `i`, cần biết chắc còn dữ liệu phía sau hay không.

- **Giải pháp:** Gắn cố định toàn bộ `header` (chứa `nonce_prefix` riêng của tệp), chỉ số khối `i` và cờ `last_flag` vào `AAD` của mỗi khối. Cờ `last_flag` được xác định chính xác qua thao tác xem trước một byte (`peek`) sau mỗi lần đọc; ở phía giải mã, tệp rỗng không có khối nào cũng bị phát hiện và báo `AuthFailed`. Đồng thời, các lớp `ChunkEncryptor` và `ChunkDecryptor` quản lý trạng thái kết thúc nội bộ để ngăn caller tiếp tục gọi sau khi đã xử lý khối cuối.

### 4.4. Đồng bộ nơi sinh `object_id` với `AAD` của `KeyWrap` (`B2`)

Trong thiết kế ban đầu, giao thức `KeyWrap` đã ràng buộc `object_id` (`user_id`, `note_id`, `msg_id`) vào `AAD` ngay tại phía client để chống đánh tráo khóa bọc. Tuy nhiên, nếu cơ sở dữ liệu phía server tự sinh khóa chính dạng số tăng dần lúc chèn bản ghi, client sẽ **chưa biết ID** để bọc khóa trước khi gửi yêu cầu đăng ký hay tải ghi chú.

- **Giải pháp:** Trong bản bổ sung quyết định `G0 v2`, cả nhóm thống nhất dùng `object_id` dạng chuỗi `22` ký tự `base64url` (`16` byte ngẫu nhiên) do **client tự sinh trước** cho `user_id`, `note_id`, `msg_id` (giữ riêng `share_id` do server sinh vì đây là bí mật truy cập). Nhờ đó `B2` giữ nguyên độ chặt bảo mật của `AAD`, còn phía server chỉ cần kiểm tra biểu diễn chính tắc và trả mã lỗi `409` nếu trùng.

### 4.5. `ID` bắt đầu bằng dấu `-` gây lỗi phân tích lệnh `CLI11` (`B2`, `A3`)

Sau khi ghép `A3` và các lệnh ghi chú, nhóm phát hiện một lỗi thực tế: do bảng chữ `base64url` chứa ký tự `'-'`, khoảng `1/64` ID sinh ngẫu nhiên bắt đầu bằng dấu `-` (ví dụ `-FbD2KvGqUQugsq56wAAAA`). Khi truyền ID đó vào các lệnh như tải xuống hay xóa, `CLI11` hiểu nhầm là tùy chọn không hợp lệ thay vì đối số vị trí.

- **Giải pháp:** Cập nhật hàm `new_object_id()` để sinh lại khi ký tự đầu bằng `'-'`, đồng thời **giữ nguyên `is_valid_object_id()` vẫn chấp nhận ID cũ bắt đầu bằng `'-'`** để không làm hỏng các ghi chú/tài khoản đã tồn tại (vì ID đã nằm trong `AAD` của khóa bọc nên không thể đổi lại). Tài liệu `docs/A3-cli.md` cũng hướng dẫn người dùng đặt `--` ngay trước các ID cũ này khi chạy CLI.

### 4.6. Nhập mật khẩu ẩn ký tự đa nền tảng và tương thích Unicode (`A3`, `B2`)

Việc đọc mật khẩu an toàn khác nhau giữa Windows và POSIX, đồng thời mật khẩu tiếng Việt có dấu trên Windows dễ bị sai lệch byte nếu đọc qua bảng mã console cũ (codepage) thay vì `UTF-8`. Ngoài ra, các kịch bản kiểm thử tự động không có terminal tương tác để gõ mật khẩu.

- **Giải pháp:**
  - Xây dựng module nhập mật khẩu tách nhánh rõ: dùng `termios` tắt cờ `ECHO` trên POSIX; dùng `ReadConsoleW` đọc `UTF-16`, chuyển chuẩn sang `UTF-8` và xóa bộ đệm ngăn xếp bằng `SecureZeroMemory` trên Windows.
  - Hỗ trợ đọc từ biến môi trường `LAB02_PASSWORD` (phục vụ test tự động) và từ pipe khi đầu vào không phải terminal.
  - **Giới hạn đã biết:** Nhánh `ReadConsoleW` trên Windows chưa được kiểm thử trên console tương tác thật, và mật khẩu chưa được chuẩn hóa Unicode (`NFC`/`NFKC`) — cùng một ký tự có dấu gõ theo hai tổ hợp byte khác nhau trên hai hệ điều hành có thể không khớp khóa khi đăng nhập. Giới hạn này đã được ghi nhận rõ trong tài liệu giao diện `account.h`, `docs/A3-cli.md` và có test case riêng.

### 4.7. Rủi ro server độc hại thao túng tham số `Argon2id` (`B2`, `A3`)

Vì client phải hỏi server để lấy `salt` và tham số `Argon2id` trước khi đăng nhập, một server độc hại (hoặc bị chiếm quyền) có thể trả về tham số cực yếu để hạ cấp độ khó vét cạn mật khẩu, hoặc trả về `memory_kib` quá lớn nhằm làm client cạn bộ nhớ và treo máy.

- **Giải pháp:** Đặt hàm kiểm tra `validate_kdf_params` ngay trước mọi lời gọi `Argon2id` phía client, chỉ chấp nhận bộ nhớ trong khoảng `64 MiB .. 1 GiB`, số vòng `3 .. 16` và số luồng `1 .. 8`. Mọi giá trị nằm ngoài khoảng đều bị từ chối tức thì trước khi cấp phát bộ nhớ tính toán.

---

## Chương 5. Kiểm thử (phần TV2)

### 5.1. Phương pháp và công cụ kiểm thử

Phần kiểm thử của TV2 (`B1`, `B2`, `A3`) sử dụng **GoogleTest 1.18.0** tích hợp chạy tự động qua **CTest** (`gtest_discover_tests`) trên cấu hình `windows-debug` (MSVC `19.44`, OpenSSL `3.5.10`, C++17). Các bài kiểm thử được thiết kế theo 4 lớp bổ trợ nhau:

1. **Đối chiếu test vector chuẩn quốc tế:** xác nhận tính tương thích tuyệt đối với **NIST SP 800-38D** (AES-256-GCM TC13 rỗng và TC15), **RFC 5869** (HKDF-SHA256 TC1 và TC3), **RFC 7748** (X25519) và **RFC 4648** (Base64URL không đệm).
2. **Kiểm thử đơn vị và tấn công biên (`unit & negative testing`):** kiểm tra sai khóa, sửa đổi từng byte, cắt bớt/đảo thứ tự/ghép khối, sai nhãn `AAD`, tráo `object_id`, điểm bậc thấp X25519, lỗi đọc đĩa (`badbit`), kích thước bất thường và dữ liệu giải mã không chính tắc.
3. **Kiểm thử an toàn lưu trữ cục bộ:** xác nhận `session.json` không bao giờ chứa mật khẩu, `MK`, `KEK`, `UK` hay khóa riêng rõ; phát hiện tệp hỏng; `SecretString`/`SecureBytes` tự xóa dữ liệu.
4. **Kiểm thử tích hợp luồng đăng ký–đăng nhập qua HTTP thật (`A3Flow`):** dựng server HTTP và SQLite tạm trên `localhost`, xác minh từ lúc hỏi salt đến khi khôi phục khóa và chặn phản hồi độc hại/hạ cấp tham số `Argon2id` từ server.

### 5.2. Danh mục và kết quả kiểm thử của TV2

Kết quả chạy thực tế ngày **29/12/2026** (commit `dc2cf4b`, bản `windows-debug`):

| Tệp kiểm thử | Module | Nội dung kiểm thử chính | Kết quả (Windows) | Thời gian |
|---|---|---|---|---|
| `test_primitives.cpp` | `B1` | CSPRNG (gồm chặn kích thước quá lớn), SHA-256, `constant_time_equal`, HKDF (**RFC 5869** TC1/TC3, tách nhãn `"auth"`/`"kek"`), Argon2id (tính tất định, multi-lane, tham số thật `64 MiB/t=3`), AES-256-GCM (**NIST** TC13/TC15, phát hiện sửa byte), `seal`/`open`, X25519 (**RFC 7748**, chặn điểm bậc thấp, `fingerprint` bắt buộc `32` byte thô), Base64URL (**RFC 4648**), ngữ nghĩa di chuyển của `SecureBytes` | **25 / 25 Passed** | `4,18 s` |
| `test_chunked.cpp` | `B1` | Kiểm tra header, mã hóa/giải mã ở kích thước biên & tệp lớn, ngẫu nhiên hóa theo tệp, sai khóa, cắt giữa/đầu khối, đảo thứ tự khối, ghép khối từ tệp khác, sửa từng byte bất kỳ, thêm khối giả, khớp định dạng `buffer` với `stream`, chặn lỗi đọc đĩa (`badbit`) không bị hiểu nhầm là `EOF` | **15 / 15 Passed** | `1,28 s` |
| `test_keywrap.cpp` | `B1` | Round-trip bọc/mở khóa, nonce mới mỗi lần bọc, ràng buộc chặt nhãn mục đích và `object_id` trong `AAD`, phát hiện sửa/dữ liệu hỏng, cố định nhãn `AAD`, minh họa luồng E2E bằng X25519 + HKDF | **6 / 6 Passed** | `0,51 s` |
| `test_account.cpp` | `B2` | Sinh `object_id` hợp lệ/duy nhất, không bắt đầu bằng `'-'`, vẫn chấp nhận ID cũ có `'-'`, từ chối ID sai; kiểm tra khoảng KDF chặn hạ cấp/DoS; request đăng ký không chứa bí mật rõ; đăng nhập khôi phục đúng khóa & `auth_key`; sai mật khẩu/tráo blob/sai `user_id` đều thất bại; vòng đời `NK` & ràng buộc `note_id`; liên thông X25519; test ghi nhận giới hạn chưa chuẩn hóa Unicode | **17 / 17 Passed** | `39,00 s` |
| `test_A3_session.cpp` | `A3` | Lưu/đọc/ghi đè `session.json`, phát hiện tệp hỏng, tôn trọng `LAB02_HOME`, tệp phiên không chứa khóa/mật khẩu rõ, đọc `exp` của JWT & từ chối rác, kiểm tra hết hạn phiên, quy tắc `username` khớp server, `LAB02_PASSWORD`, `SecretString` tự xóa & chỉ move, `ApiClient` từ chối giao thức không phải `http://` *(lưu ý: ca `FileIsOwnerOnly` kiểm tra quyền POSIX `0600` chỉ chạy trên Linux/macOS)* | **10 / 10 Passed** *(+1 ca POSIX-only)* | `3,02 s` |
| `test_A3_flow.cpp` | `A3` | Đăng ký rồi đăng nhập khôi phục đúng bộ khóa, sai mật khẩu và user lạ cho kết quả giống hệt nhau, từ chối trùng `username`, kiểm tra cục bộ trước khi gọi mạng, dùng lại phiên đã lưu, **từ chối tham số KDF bị server hạ cấp**, từ chối phản hồi hỏng | **7 / 7 Passed** | `27,79 s` |
| **Tổng phần TV2** | `B1`, `B2`, `A3` | **6 tệp kiểm thử** (`81` ca trong mã nguồn; `80` ca biên dịch trên Windows) | **80 / 80 Passed (100%)** | **`75,78 s`** |

### 5.3. Nhận xét từ kết quả thực thi thực tế

- **Tỷ lệ đạt:** toàn bộ **80/80 test case** của TV2 biên dịch trên Windows đều vượt qua (**100%**). Trên toàn hệ thống (bản `windows-debug`, tổng **`139`** test case được CTest phát hiện trên Windows; **`140`** nếu tính thêm ca `SessionStore.FileIsOwnerOnly` trên POSIX), **139/139 test case đều đạt** khi chạy ngoài sandbox (`134/139` pass trong sandbox hạn chế; `5` test liên quan `fs::create_hard_link` bị sandbox Windows chặn quyền `Access is denied` và đã pass **5/5** khi chạy trực tiếp trên máy).
- **Thời gian chạy:** phần lớn thời gian nằm ở `test_account.cpp` (`39,00 s`) và `test_A3_flow.cpp` (`27,79 s`) do các bài test này chạy thật **`Argon2id` (`64 MiB, 3 vòng`)** ở chế độ **Debug** không tối ưu hóa (`Argon2.RealParametersRun` riêng lẻ mất `2,24 s`). Điều này xác nhận hàm dẫn xuất khóa hoạt động đúng với chi phí tính toán đủ cao để gây khó khăn cho tấn công vét cạn; các test mật mã đối xứng/băm/chunked còn lại chỉ tốn từ vài chục mili-giây đến hơn `1` giây.
- **Đối chiếu yêu cầu mục 2.1 PDF:** phần kiểm thử của TV2 bao phủ trọn vẹn yêu cầu **mã hóa/giải mã & bảo vệ khóa** (vector chuẩn, toàn vẹn khối, AAD bọc khóa, xóa bộ nhớ) và đóng góp phần kiểm thử phía client cho yêu cầu **xác thực người dùng** (kể cả các trường hợp lỗi và chặn hạ cấp KDF).
- **Điểm cần kiểm thử bổ sung:** ca `SessionStore.FileIsOwnerOnly` (kiểm tra quyền tệp `0600`) mới thực thi trên môi trường POSIX; chưa có kiểm thử tự động trên console tương tác Windows thật cho nhánh nhập mật khẩu `ReadConsoleW`.

---

## Chương 6. Cải tiến tương lai và giới hạn đã biết (phần TV2)

Bảng dưới đây phân biệt rõ các **giới hạn đã biết** của phần `B1`, `B2`, `A3` trong phiên bản hiện tại và **hướng cải tiến** tương ứng trong tương lai:

| Hạng mục | Giới hạn ở phiên bản hiện tại | Đề xuất cải tiến |
|---|---|---|
| **Chuẩn hóa Unicode mật khẩu** (`B2`) | Mật khẩu được đưa nguyên byte `UTF-8` vào `Argon2id`, chưa chuẩn hóa `NFC`/`NFKC`; cùng một mật khẩu có dấu gõ theo hai tổ hợp byte khác nhau trên hai hệ điều hành có thể không đăng nhập được | Áp dụng chuẩn hóa Unicode (ưu tiên `NFC` hoặc `NFKC` nhất quán ở mọi client) trước khi truyền vào `Argon2id` |
| **Đổi mật khẩu tài khoản** (`B2`) | Chưa triển khai lệnh/API đổi mật khẩu | Tận dụng tầng trung gian `UK` đã thiết kế sẵn: người dùng xác thực bằng mật khẩu cũ để mở `UK`, dẫn xuất `auth_key`/`KEK` mới và chỉ bọc lại duy nhất khối `wrapped_uk` (`60` byte) mà không phải mã hóa lại các ghi chú |
| **Tự động nâng cấp tham số KDF** (`B2`, `A3`) | Đã lưu `kdf_m_kib`, `kdf_t`, `kdf_p` theo từng tài khoản để sẵn sàng nâng cấp, nhưng chưa có luồng tự động tái dẫn xuất khi mức khuyến nghị tăng theo thời gian | Khi đăng nhập thành công bằng tham số cũ yếu hơn ngưỡng chuẩn mới, client tự tính lại `MK` với tham số mạnh hơn và cập nhật `wrapped_uk` cùng `auth_key` mới lên server |
| **Bảo mật kênh truyền & thu hồi phiên** (`A3`) | Demo chạy qua `HTTP` thuần (chỉ an toàn trên `localhost`); lệnh `logout` chỉ xóa tệp phiên cục bộ, token cũ vẫn hợp lệ trên server đến khi hết `exp` | Bắt buộc `HTTPS/TLS` khi triển khai mạng ngoài; kết hợp cơ chế thu hồi token phía server (denylist theo `jti` hoặc mô hình access/refresh token ngắn hạn) |
| **Bảo vệ tệp phiên trên Windows** (`A3`) | Quyền `0600` (POSIX) bảo vệ tốt trên Linux/macOS, nhưng chưa áp dụng ACL riêng hoặc mã hóa bằng API hệ điều hành trên Windows | Bổ sung thiết lập ACL chỉ tài khoản hiện tại được truy cập, hoặc tích hợp **Windows DPAPI** / kho khóa hệ điều hành (OS Keychain/Keyring) để bảo vệ `session.json` |
| **Chính sách độ mạnh mật khẩu & khôi phục** (`A3`, `B2`) | Đăng ký mới chỉ yêu cầu tối thiểu `8` ký tự và chưa có cơ chế khôi phục nếu quên mật khẩu (do server không giữ khóa giải mã) | Kiểm tra độ mạnh mật khẩu phía client (entropy/danh sách mật khẩu yếu); cung cấp **mã khôi phục ngoại tuyến (recovery key)** bọc một bản sao thứ hai của `UK` |
| **Chống tráo bộ nhớ (swap) & dọn bộ nhớ sâu hơn** (`B1`, `A3`) | `SecureBytes`/`SecretString` đã xóa khóa bằng `OPENSSL_cleanse` khi hủy, nhưng hệ điều hành vẫn có thể ghi trang bộ nhớ (page out) xuống ổ cứng khi thiếu RAM | Khóa vùng nhớ nhạy cảm bằng `mlock` (POSIX) hoặc `VirtualLock` (Windows) cho các đối tượng chứa khóa trong RAM |
| **Độ tin cậy & kiểm thử nâng cao** (`B1`, `A3`) | Nhánh đọc mật khẩu ẩn ký tự `ReadConsoleW` chưa được kiểm thử trên console tương tác Windows thật; chưa chạy kiểm thử ngẫu nhiên (fuzzing) | Bổ sung kiểm thử thủ công/tự động hóa trên console Windows thực tế, tích hợp **CI đa nền tảng** (Windows/Linux/macOS) và chạy fuzzing cho `ChunkHeader::parse`, `base64url_decode`, `SessionStore::load` |
| **Xử lý đầu ra lớn & tái sử dụng ngữ cảnh AEAD** (`B1`) | Mỗi khối mã hóa/giải mã `64 KiB` đang tạo mới và hủy một ngữ cảnh `EVP_CIPHER_CTX` | Tái sử dụng một `EVP_CIPHER_CTX` xuyên suốt một phiên `ChunkEncryptor`/`ChunkDecryptor` (chỉ đặt lại khóa/nonce/AAD mỗi khối) để giảm chi phí cấp phát khi xử lý tệp rất lớn |
