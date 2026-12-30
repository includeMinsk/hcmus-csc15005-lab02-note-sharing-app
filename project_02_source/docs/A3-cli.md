# A3: CLI client (đăng ký, đăng nhập, phiên)

## Lệnh

| Lệnh                                                        | Chức năng                                                                    |
| ----------------------------------------------------------- | ---------------------------------------------------------------------------- |
| `client register -u <tên> [-s <url>]`                       | Đăng ký. Hỏi mật khẩu hai lần (ẩn ký tự), tối thiểu 8 ký tự.                 |
| `client login -u <tên> [-s <url>]`                          | Đăng nhập, lưu phiên vào `session.json`.                                     |
| `client whoami`                                             | Xem phiên hiện tại và thời điểm hết hạn (không gọi mạng).                    |
| `client logout`                                             | Xóa phiên trên máy này. Token cũ vẫn hợp lệ trên server cho đến khi hết hạn. |
| `client info`                                               | Phiên bản OpenSSL và trạng thái Argon2id.                                    |
| `client share <id> [--expires <giây>] [--max-views <lượt>] [--require-auth]` | Tạo link chia sẻ tạm thời cho ghi chú. |
| `client open "<url>" [-o <tệp>] [--force]` | Tải blob theo link, tách NK sau `#`, rồi giải mã và lưu tệp. |
| `client revoke <share_id>` | Hủy link chia sẻ của mình. |

## Chia sẻ tạm thời (C2, C3a)

- `share` yêu cầu phiên đăng nhập và mật khẩu để mở UK, sau đó lấy NK đã bọc của
  ghi chú. URL có dạng `http://host:port/s/{share_id}#{nk_base64url}`; phần sau `#`
  là NK và không được gửi trong request đến server.
- `--expires` mặc định là 3600 giây, tối đa 30 ngày; `--max-views 0` (mặc định)
  nghĩa không giới hạn lượt.
- `--require-auth`: người mở phải đăng nhập. Tài khoản nào đã đăng nhập và có link
  đều mở được.
- `open` không yêu cầu đăng nhập với link thường. Nếu có phiên còn hạn, token chỉ
  được gửi khi địa chỉ server trong link trùng khớp địa chỉ đã đăng nhập
  (`localhost` và `127.0.0.1` được coi là khác nhau).
- Không có `-o` mà tên gốc đã tồn tại thì lưu thành `tên (1).đuôi`. `--force` cho
  phép ghi đè tệp, nhưng không bao giờ thay một thư mục.
- `revoke` cần đăng nhập và chỉ chủ ghi chú hủy được. `share_id` là đoạn giữa
  `/s/` và `#` trong link. Hủy link không thu hồi được tệp người nhận đã tải.
- Server chỉ tăng lượt khi link còn hiệu lực, người mở đủ quyền và blob đọc thành
  công. Mỗi response `200` tính một lượt, kể cả khi người nhận sai khóa hoặc không
  lưu được tệp.
- `401` nghĩa link yêu cầu đăng nhập; `404` nghĩa không tồn tại, đã hủy hoặc thiếu
  blob; `410` nghĩa hết hạn hoặc hết lượt.

Địa chỉ server: `--server`, hoặc biến `LAB02_SERVER`, mặc định `http://127.0.0.1:8080`. Chỉ hỗ trợ `http://`.
Thư mục phiên: `$LAB02_HOME`, hoặc `~/.lab02` (Windows: `%APPDATA%\lab02`).

## Nhập mật khẩu

Thứ tự: biến `LAB02_PASSWORD` (cho kịch bản và test) → terminal tắt hiển thị ký tự → một dòng từ stdin khi bị pipe.
Không bao giờ nhận mật khẩu qua đối số dòng lệnh (lộ trong lịch sử shell và danh sách tiến trình).

## Tệp phiên

Chứa: token JWT, `user_id`, `username`, salt và tham số KDF, `wrapped_uk`, `wrapped_private_key` (đã bọc).
**Không** chứa mật khẩu, MK, KEK, UK hay khóa riêng ở dạng rõ. Lệnh cần khóa sẽ hỏi lại mật khẩu rồi mở khóa trong RAM.
POSIX: quyền 0600 (tạo trước khi ghi token).

## Cho TV3 và TV4: thêm lệnh mới

```cpp
// commands.h: khai báo void register_note_commands(CLI::App&);  rồi gọi trong main.cpp
Session s = client::require_session(store);              // báo lỗi thân thiện nếu chưa đăng nhập / hết hạn
ApiClient api = client::make_api_client(s);              // đã gắn Bearer token
SecretString pw = client::read_password("Mat khau: ");
crypto::UnlockedAccount acc = client::unlock_session_keys(s, pw.view());   // acc.uk, acc.private_key
api.request_ok("PUT", "/api/notes/" + id + "/blob", blob_bytes, "application/octet-stream");
```

`ApiError` mang `http_status()` và `code()` của server; `main` in thông báo cho người dùng.

## Giới hạn đã biết

- Truyền qua HTTP thường (demo trên localhost). `auth_key` và token đi qua mạng không mã hóa nếu server ở máy khác; triển khai thật cần TLS.
- Chưa có thu hồi token phía server (`logout` chỉ xóa phiên cục bộ).
- Mật khẩu chưa được chuẩn hóa Unicode (xem `crypto/account.h`).
- Nhập mật khẩu qua `ReadConsoleW` trên Windows chưa được kiểm thử trên máy thật.

## ID bắt đầu bằng dấu `-`

ID của ghi chú, tài khoản và thư là 22 ký tự base64url nên có thể chứa `-`.
Các ID được tạo **sau** bản vá `fix-object-id-leading-dash` không bao giờ bắt đầu bằng `-`.
Các ID tạo **trước** đó vẫn có thể bắt đầu bằng `-` (khoảng 1/64) và không thể đổi,
vì ID là một phần dữ liệu xác thực của khóa đã bọc.

Với ID như vậy, thêm `--` ngay trước ID để CLI không hiểu nhầm là tùy chọn.
Các tùy chọn khác đặt **trước** `--`:

    client download -- -FbD2KvGqUQugsq56wAAAA
    client delete   -- -FbD2KvGqUQugsq56wAAAA
    client download --force -o ghi-chu.txt -- -FbD2KvGqUQugsq56wAAAA

Dấu hiệu gặp lỗi này: CLI báo `id is required` hoặc `The following arguments were not expected`
dù bạn đã gõ ID.