# D2: Lệnh gửi, nhận ghi chú đầu-cuối và kiểm tra fingerprint

Phần client của D2, dùng khung CLI của A3, mã hóa ghi chú của B3 và khóa phiên của D1. API phía server: `docs/D2-api.md`.

## Lệnh

| Lệnh | Chức năng |
|---|---|
| `client fingerprint` | Fingerprint của chính mình, tính từ khóa riêng (hỏi mật khẩu). Báo động nếu server đang phát khóa khác. |
| `client fingerprint <tên>` | Fingerprint của người khác theo khóa server trả về, và đã xác nhận hay chưa. |
| `client send <id ghi chú> --to <tên> [--fingerprint "<chuỗi>"]` | Gửi ghi chú của mình cho người khác. |
| `client inbox [--ids-only]` | Xem hộp thư. `--ids-only`: không hỏi mật khẩu, không giải mã tên tệp. |
| `client receive <id thư> [-o <tệp>] [--force]` | Tải thư về rồi giải mã. |

Cần đăng nhập trước. Mật khẩu nhập theo quy tắc của `docs/A3-cli.md`.

## Ví dụ: Alice gửi cho Bob

```text
Bob   > client fingerprint                      # đọc chuỗi này cho Alice qua điện thoại
Alice > client upload "ke hoach.pdf"            # in ra ID ghi chú
Alice > client send <id ghi chú> --to bob       # hiện fingerprint, đối chiếu rồi gõ y
Bob   > client inbox                            # in ra ID thư
Bob   > client receive <id thư>
```

## Quy tắc tin khóa công khai

Server có thể tráo khóa công khai của người nhận để đọc trộm, nên client không gửi khi chưa tin khóa:

1. **Có `--fingerprint`:** phải khớp với khóa server trả về. Dùng cho kịch bản tự động, hoặc khi người nhận đã đổi khóa thật.
2. **Đã xác nhận trước đó:** khớp thì gửi luôn. Khác thì dừng và cảnh báo, không cho bỏ qua bằng cách gõ `y`.
3. **Lần đầu:** hiện fingerprint và hỏi. Mặc định là không. Khi stdin không phải terminal thì từ chối và yêu cầu `--fingerprint`.

Fingerprint đã xác nhận nằm trong `known_keys.json`, cùng thư mục với tệp phiên, tách theo địa chỉ server và tên người dùng. Tệp hỏng thì báo lỗi, không coi như lần đầu.

## Luồng dữ liệu

- **Gửi:** lấy ghi chú → mở NK bằng UK → sinh cặp khóa X25519 tạm → khóa phiên → bọc NK → gửi. Khóa riêng tạm và khóa phiên bị xóa ngay (D1). Nội dung không phải tải lên lại.
- **Nhận:** tính lại khóa phiên từ khóa riêng → mở NK → tải blob → giải mã vào tệp tạm. Chỉ lưu thành tệp đích khi toàn bộ dữ liệu đã được xác thực.
- Tên tệp do người gửi đặt nên bị từ chối nếu chứa đường dẫn hoặc ký tự điều khiển; khi đó dùng `-o`.

## Giới hạn đã biết

- **Tên người gửi không được xác thực bằng mật mã** (G0 v2 mục 3): server có thể sửa. Lệnh `inbox` có in lưu ý này.
- Người gửi xóa ghi chú thì thư cũng mất. Người đã nhận rồi vẫn giữ tệp đã giải mã.
- Chưa có lệnh xóa một thư khỏi hộp thư.
- Khoảng 1/64 ID bắt đầu bằng dấu `-` và bị CLI hiểu nhầm là tùy chọn (báo `id is required`). Khi đó đặt ID ở cuối, sau `--`: `client receive -- <id>`, `client send --to bob -- <id>`. Lệnh `download` và `delete` cũng vậy.
