# Ứng dụng chia sẻ ghi chú bảo mật

Đồ án Lab02, môn Nhập môn mã hóa – mật mã (CSC15005). Ứng dụng client-server viết bằng C++17, chạy bằng dòng lệnh. Ghi chú là một tệp bất kỳ, tối đa 50 MiB.

- **Mã hóa tại client:** mỗi ghi chú một khóa AES-256-GCM riêng. Server không thấy mật khẩu, nội dung, tên tệp hay khóa ghi chú.
- **Xác thực:** mật khẩu qua Argon2id, phiên đăng nhập bằng JWT có hạn 1 giờ.
- **Chia sẻ qua URL tạm thời:** giới hạn thời gian, số lượt mở, yêu cầu đăng nhập, hủy link. Link hết hạn được tự động xóa.
- **Chia sẻ đầu-cuối:** trao đổi khóa X25519, mỗi lần gửi một khóa phiên dùng một lần, đối chiếu fingerprint để phát hiện khóa bị tráo.

## 1. Yêu cầu

- Windows x64
- Visual Studio 2022 hoặc Build Tools, có workload **Desktop development with C++**
- Git và CMake 4.4.5 trở lên
- [vcpkg](https://github.com/microsoft/vcpkg), biến môi trường `VCPKG_ROOT` trỏ tới thư mục vcpkg

Nếu chưa có vcpkg:

```powershell
git clone https://github.com/microsoft/vcpkg.git C:\vcpkg
C:\vcpkg\bootstrap-vcpkg.bat
setx VCPKG_ROOT "C:\vcpkg"
```

Sau đó mở lại terminal để nhận biến mới.

## 2. Biên dịch

Mở PowerShell tại thư mục project_02_source(thư mục project_02_test phải nằm cạnh nó):

```powershell
cmake --preset windows
cmake --build --preset windows-debug
```

Lần đầu vcpkg phải tải và biên dịch thư viện, có thể mất vài chục phút và cần vài GB trống. Gặp lỗi thì xem [docs/build.md](docs/build.md).

## 3. Chạy

### Khởi động server

Server cần hai bí mật, mỗi bí mật tối thiểu 32 byte. Trong **terminal 1**:

```powershell
$env:SERVER_PEPPER = "thay-bang-chuoi-ngau-nhien-it-nhat-32-ky-tu"
$env:JWT_SECRET    = "thay-bang-chuoi-khac-cung-it-nhat-32-ky-tu"
.\build\windows\server\Debug\server.exe
```

Hai chuỗi trên chỉ để chạy thử, dùng thật phải thay bằng chuỗi ngẫu nhiên. Giữ nguyên `SERVER_PEPPER` giữa các lần chạy, nếu đổi thì tài khoản cũ không đăng nhập được.

Dữ liệu nằm trong thư mục `data/`. Nhấn `Ctrl+C` để dừng server.

### Lưu và chia sẻ ghi chú qua link

Trong **terminal 2** (Alice):

```powershell
Set-Alias client .\build\windows\client\Debug\client.exe
client register -u alice
client login -u alice
"Noi dung bi mat" | Out-File ghichu.txt
client upload ghichu.txt
client list
client share <id ghi chú> --expires 600 --max-views 3
```

Mật khẩu có tối thiểu 8 ký tự và **không hiện ra khi gõ**. Lệnh `share` in ra một link. Mở link, không cần đăng nhập (nhớ đặt link trong dấu ngoặc kép):

```powershell
client open "<link>" -o nhan-tu-link.txt
```

### Gửi đầu-cuối cho người dùng khác

Trong **terminal 3** (Bob), dùng thư mục phiên riêng để không ghi đè phiên của Alice:

```powershell
Set-Alias client .\build\windows\client\Debug\client.exe
$env:LAB02_HOME = "$HOME\lab02-bob"
client register -u bob
client login -u bob
client fingerprint
```

Bob đọc fingerprint cho Alice qua kênh khác (gọi điện, gặp mặt). Alice gửi, đối chiếu chuỗi hiện ra rồi gõ `y`:

```powershell
client send <id ghi chú> --to bob
```

Bob nhận:

```powershell
client inbox
client receive <id thư> -o nhan-tu-alice.txt
```

## 4. Các lệnh của client

| Lệnh | Chức năng |
|---|---|
| `register -u <tên>` | Đăng ký |
| `login -u <tên>` | Đăng nhập |
| `whoami` / `logout` | Xem / xóa phiên trên máy này |
| `upload <tệp>` | Mã hóa và tải lên |
| `list [--ids-only]` | Liệt kê ghi chú |
| `download <id> [-o <tệp>] [--force]` | Tải về và giải mã |
| `delete <id>` | Xóa ghi chú |
| `share <id> [--expires <giây>] [--max-views <lượt>] [--require-auth]` | Tạo link tạm thời (mặc định 1 giờ, tối đa 30 ngày) |
| `open "<link>" [-o <tệp>] [--force]` | Mở link |
| `revoke <share_id>` | Hủy link; `share_id` là đoạn giữa `/s/` và `#` |
| `fingerprint [<tên>]` | Xem fingerprint của mình hoặc người khác |
| `send <id> --to <tên> [--fingerprint "<chuỗi>"]` | Gửi đầu-cuối |
| `inbox [--ids-only]` | Xem hộp thư |
| `receive <id thư> [-o <tệp>] [--force]` | Nhận và giải mã |
| `info` | Xem phiên bản OpenSSL |

Thêm `--help` sau mỗi lệnh để xem đầy đủ tùy chọn.

## 5. Cấu hình

| Biến môi trường | Mặc định | Ý nghĩa |
|---|---|---|
| **Server** | | |
| `SERVER_PEPPER`, `JWT_SECRET` | bắt buộc | Hai bí mật của server, mỗi biến tối thiểu 32 byte |
| `SERVER_HOST`, `SERVER_PORT` | `127.0.0.1`, `8080` | Địa chỉ lắng nghe |
| `DB_PATH`, `BLOB_DIR` | `data/notes.db`, `data/blobs` | Nơi lưu dữ liệu |
| `CLEANUP_INTERVAL_SEC` | `60` | Chu kỳ xóa link hết hạn (giây) |
| `CLEANUP_GRACE_SEC` | `86400` | Thời gian giữ link sau khi hết hạn (giây) |
| **Client** | | |
| `LAB02_SERVER` | `http://127.0.0.1:8080` | Địa chỉ server |
| `LAB02_HOME` | `%APPDATA%\lab02` | Thư mục lưu phiên |
| `LAB02_PASSWORD` | không có | Mật khẩu cho kịch bản tự động, không nên dùng khi chạy bình thường |

## 6. Kiểm thử

```powershell
ctest --preset windows-debug -j 4
```

Kết quả mong đợi trên Windows: 167 test đều đạt. Chỉ chạy test đầu-cuối: thêm `-L e2e`. Danh sách kịch bản: [docs/T-kiem-thu.md](docs/T-kiem-thu.md).

## 7. Cấu trúc mã nguồn

| Thư mục | Nội dung |
|---|---|
| `crypto/` | Thư viện mật mã dùng chung, bọc OpenSSL |
| `client/` | Chương trình dòng lệnh |
| `server/` | HTTP API, SQLite, lưu blob, dọn link hết hạn |
| `docs/` | Thiết kế, đặc tả API, hướng dẫn build|

Hai thư mục nằm cạnh project_02_source/: project_02_test/ (unit test, test tích hợp, test đầu-cuối trong e2e/) và project_02_report/ (báo cáo).

Thư viện: OpenSSL 3.5.10, cpp-httplib 0.71.0, SQLite 3.55.0, jwt-cpp 0.7.3, CLI11 2.7.2, nlohmann-json 3.12.0, GoogleTest 1.18.0. Phiên bản được ghim trong `vcpkg.json`.

## 8. Giới hạn đã biết

- Dùng HTTP, chưa có TLS. Chỉ nên chạy trên một máy hoặc mạng tin cậy.
- Tên người gửi trong hộp thư do server khai, không được xác thực bằng mật mã.
- `logout` chỉ xóa phiên trên máy; token vẫn hợp lệ đến khi hết hạn.
- Không khôi phục được ghi chú nếu quên mật khẩu.
- Hủy link không thu hồi được tệp người khác đã tải.
