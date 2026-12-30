# C1: Đặc tả API ghi chú

Tài liệu này quy định cụ thể các route HTTP cho API server thuộc C1. Nội dung
không bao gồm CLI (xem `A3-cli.md`) và mã hóa phía client (B3). Phần chia sẻ tạm
thời (C2, C3a) nằm ở cuối tài liệu.

Tất cả route đều yêu cầu người dùng đã xác thực, trừ `GET /s/{share_id}` (chỉ yêu
cầu khi link được tạo với `require_auth`). Server lấy `owner_id`
từ thông tin xác thực của request; client không được gửi `owner_id`. Cho đến khi
A2 cung cấp chức năng xác minh JWT, server sẽ từ chối các route này thay vì chấp
nhận token dùng cho phát triển. Module route C1 nhận một hàm xác thực được
truyền từ bên ngoài để có thể kiểm thử API độc lập với A2.

## Các route

| Phương thức và đường dẫn      | Request                                            | Thành công                                                |
| ----------------------------- | -------------------------------------------------- | --------------------------------------------------------- |
| `POST /api/notes`             | JSON: `id`, `enc_name`, `wrapped_nk`               | `201`, JSON `{ "id": ..., "status": "pending_blob" }`     |
| `PUT /api/notes/{id}/blob`    | Byte thô, `Content-Type: application/octet-stream` | `204`                                                     |
| `GET /api/notes`              | —                                                  | `200`, JSON `{ "notes": [...] }`                          |
| `GET /api/notes/{id}`         | —                                                  | `200`, JSON metadata ghi chú                              |
| `GET /api/notes/{id}/blob`    | —                                                  | `200`, byte thô                                           |
| `DELETE /api/notes/{id}`      | —                                                  | `204`                                                     |
| `POST /api/notes/{id}/shares` | JSON: `expires_in`, tùy chọn `max_views`, `require_auth` | `201`, JSON `{ "share_id": ..., "expires_at": ... }` |
| `GET /s/{share_id}` | — | `200`, blob mã hóa cùng headers `X-Note-Id`, `X-Enc-Name` |
| `DELETE /api/shares/{share_id}` | — | `204` |

JSON metadata trả về cho mỗi ghi chú hoàn chỉnh gồm `id`, `enc_name`,
`wrapped_nk`, `size_bytes` và `created_at` (thời gian Unix tính bằng giây).
Server lưu metadata đã mã hóa và các byte blob mà không diễn giải nội dung; server
không giải mã ghi chú.

Việc tạo ghi chú dùng hai request vì JSON metadata và blob nhị phân có kiểu nội
dung khác nhau. Bản ghi metadata được đánh dấu đang chờ bằng `size_bytes = -1`
cho đến khi upload blob thành công lần đầu. Ghi chú đang chờ sẽ không xuất hiện
trong kết quả liệt kê, xem chi tiết hoặc tải xuống. Nếu upload thất bại, có thể
xóa ghi chú đang chờ; ID của ghi chú đó không được dùng lại. Blob chỉ được upload
một lần và có giới hạn 51 MiB.

## Kiểm tra dữ liệu và lỗi

- `id` do client tạo: base64url chuẩn, không padding, mã hóa 16 byte (22 ký tự).
  ID sai định dạng hoặc không chuẩn trả về `400`; ID bị trùng trả về `409`.
- `wrapped_nk` phải là base64url chuẩn của 60 byte (80 ký tự).
- Request chưa xác thực hoặc danh tính không hợp lệ trả về `401`.
- Ghi chú không tồn tại hoặc thuộc về người dùng khác trả về `404` (tránh tiết lộ
  sự tồn tại của ghi chú người khác).
- Blob rỗng trả về `400`; kiểu nội dung không được hỗ trợ trả về `415`; blob quá
  kích thước trả về `413`.
- Lỗi có dạng JSON `{ "error": "code", "message": "..." }`.
- Khi xóa ghi chú, các bản ghi share và E2E liên quan trong database cũng bị xóa
  theo, đồng thời file blob được xóa. API tự tạo đường dẫn lưu trữ từ note ID đã
  được kiểm tra; không sử dụng đường dẫn file do client cung cấp.

## Chia sẻ tạm thời (C2, C3a)

### `POST /api/notes/{id}/shares`

Cần JWT; chỉ chủ ghi chú (đã upload blob) được tạo link.

- `expires_in`: bắt buộc, tính bằng giây, từ 1 đến 2592000 (30 ngày).
- `max_views`: tùy chọn, từ 0 đến 1000000; `0` là không giới hạn.
- `require_auth`: tùy chọn, kiểu boolean, mặc định `false`.

Server sinh `share_id` ngẫu nhiên 128 bit; client không chọn được giá trị này.

Lỗi: `400` (body hoặc ID sai), `401`, `404` (không có ghi chú hoặc không phải chủ), `415` (`Content-Type` không phải JSON), `500`.

### `GET /s/{share_id}`

URL đầy đủ là `http://host:port/s/{share_id}#{nk_base64url}`. NK nằm sau `#` nên
không được gửi lên server. `X-Note-Id` và `X-Enc-Name` không chứa khóa.

| Mã | Ý nghĩa |
| --- | --- |
| `401` | Link yêu cầu đăng nhập nhưng thiếu token hợp lệ |
| `404` | Không tồn tại, đã hủy, đã bị dọn sau khi hết hạn (C3b), ID sai định dạng hoặc thiếu blob |
| `410` | Hết hạn hoặc hết `max_views` |
| `500` | Lỗi database hoặc đọc blob |

Link đã hủy, hết hạn hoặc hết lượt được báo `404`/`410` trước khi xét đăng nhập.

Server kiểm tra link và quyền, đọc đủ blob, rồi mới tăng `used_views` bằng một câu
`UPDATE` có điều kiện để không vượt giới hạn khi có nhiều request cùng lúc. Chỉ
response `200` tính lượt; giải mã sai khóa ở client không hoàn lại lượt.

### `DELETE /api/shares/{share_id}`

Cần JWT; chỉ chủ ghi chú hủy được. Hủy lại link đã hủy vẫn trả `204`.

Lỗi: `400` (ID sai), `401`, `404` (không tồn tại hoặc không phải chủ), `500`.