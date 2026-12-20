# Hướng dẫn build (Windows, VS Code)

## Cài một lần

1. Visual Studio 2022 hoặc Build Tools, workload "Desktop development with C++".
2. Git và CMake **>= 4.4.5** (vcpkg theo baseline hiện tại yêu cầu bản này, nếu thấp hơn vcpkg sẽ tự tải CMake riêng). Chọn bản stable, thêm vào PATH. Phiên bản git và CMake ghi ở dưới.
3. vcpkg:
   ```
   git clone https://github.com/microsoft/vcpkg.git D:\vcpkg
   D:\vcpkg\bootstrap-vcpkg.bat
   setx VCPKG_ROOT "D:\vcpkg"
   ```
   Đóng hẳn VS Code rồi mở lại để nhận biến `VCPKG_ROOT`.
4. Quan trọng: **không** `git pull` trong thư mục vcpkg khi dự án đã chốt baseline.
   Thư viện được ghim bằng `builtin-baseline` trong `vcpkg.json`. Nếu vcpkg của bạn
   quá cũ và báo không tìm thấy baseline, chạy `git -C D:\vcpkg fetch --all`.
5. VS Code: extension C/C++ và CMake Tools.

## Build

Mở terminal (Developer PowerShell hoặc terminal VS Code), tại thư mục gốc dự án:

```
cmake --preset windows
cmake --build --preset windows-debug
ctest --preset windows-debug
```

Lần đầu vcpkg tải và biên dịch thư viện nên mất vài phút đến vài chục phút
(OpenSSL lâu nhất) và cần khoảng vài GB trống trên ổ chứa vcpkg và dự án.

Trong VS Code: `Ctrl+Shift+P` -> "CMake: Select Configure Preset" -> `windows`,
rồi bấm Build.

## Kiểm tra thành công

- `ctest` báo 3 test `Toolchain.*` đều Passed (OpenSSL >= 3.2 và Argon2id chạy được).
- Chạy thử client: `build\windows\client\Debug\client.exe info`.

## Đường dẫn có dấu cách

Luôn đặt đường dẫn trong dấu ngoặc kép khi gõ lệnh.

## Xử lý lỗi thường gặp

### Lỗi `curl operation failed with error code 60` (SSL peer certificate)

Máy bị phần mềm chen vào kết nối HTTPS (VPN, proxy, diệt virus quét HTTPS, mạng trường)
nên vcpkg không tải được file. Cách xử lý, theo thứ tự:

1. Tắt VPN/proxy hoặc tính năng quét HTTPS của diệt virus, thử đổi sang hotspot điện thoại, rồi chạy lại.
2. Nếu không được: tải tay file bằng trình duyệt rồi chép vào `D:\vcpkg\downloads\`.
   - Link và tên file cần đặt nằm trong dòng `Downloading <link> -> <tên file>` của log.
   - Đặt đúng tên file như sau dấu `->`, không giải nén, không để trong thư mục con.
   - Bật hiển thị đuôi file trong Explorer để tránh bị `.zip.zip`.
   - Chạy lại `cmake --preset windows`, lặp lại cho đến khi hết lỗi.
3. Hoặc xin thư mục `D:\vcpkg\downloads` đã đầy đủ file từ một bạn build thành công
   (cùng baseline nên các file khớp nhau).

Các file đã tải được trên một máy (để tham khảo):
PowerShell 7.6.10, 7-Zip 26.06 (`7z2606-x64.7z.exe`, `4660038b-7zr.exe`), Ninja 1.13.2,
mã nguồn cli11, brotli, cpp-httplib, googletest, openssl, jwt-cpp, nlohmann-json, sqlite3,
Strawberry Perl 5.42.2.1, NASM 3.01, Jom 1.1.7.

### Lỗi `There is not enough space on the disk`

Hết dung lượng. Giải phóng chỗ rồi chạy lại `cmake --build` (không cần cấu hình lại).
Có thể xóa `D:\vcpkg\buildtrees` và `D:\vcpkg\packages` (thư mục tạm, an toàn).
Không xóa `D:\vcpkg\downloads`.

### Lỗi `VCPKG_ROOT` không nhận

Đóng hẳn mọi cửa sổ VS Code rồi mở lại. Kiểm tra bằng `echo $env:VCPKG_ROOT`.

## Bảng thư viện và công cụ (báo cáo bắt buộc có)

| Hạng mục | Phiên bản |
|---|---|
| Hệ điều hành | Windows (x64) |
| Trình biên dịch (build code dự án) | MSVC 19.44.35225 (Visual Studio 2022 17.14), C++17 |
| Trình biên dịch (build thư viện vcpkg) | MSVC 19.44.35207 (cùng dòng 19.44, tương thích) |
| CMake | 4.5.2 |
| vcpkg baseline | 27c5bb0a5135fc82649f2634cf0488342fd3b058 |
| OpenSSL | 3.5.10 |
| cpp-httplib | 0.71.0 (kèm brotli 1.2.1) |
| SQLite3 | 3.55.0 |
| jwt-cpp | 0.7.3 |
| CLI11 | 2.7.2 |
| nlohmann-json | 3.12.0 (port #2) |
| GoogleTest | 1.18.0 |

Các phiên bản thư viện lấy từ log vcpkg theo baseline ở trên, mọi máy dùng chung baseline sẽ cho cùng kết quả.