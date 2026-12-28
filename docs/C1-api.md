# C1: Đặc tả API ghi chú

Tài liệu này quy định cụ thể các route HTTP cho API server thuộc C1. Nội dung
không bao gồm CLI (A3/C1 CLI), mã hóa phía client (B3) hoặc chia sẻ tạm thời
(C2/C3).

Tất cả route ghi chú đều yêu cầu người dùng đã xác thực. Server lấy `owner_id`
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
| `POST /api/notes/{id}/shares` | JSON: `expires_in`, tùy chọn `max_views`           | `201`, JSON `{ "share_id": ..., "expires_at": ... }`      |
| `GET /s/{share_id}`           | —                                                  | `200`, blob mã hóa cùng headers `X-Note-Id`, `X-Enc-Name` |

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

## Chia sẻ tạm thời C2

- `POST /api/notes/{id}/shares` yêu cầu JWT và chỉ chủ sở hữu ghi chú mới được tạo share.
  Request có `expires_in` tính bằng giây (1 giây đến tối đa 30 ngày) và tùy chọn
  `max_views` (`0` nghĩa không giới hạn). Server sinh `share_id` ngẫu nhiên 128 bit;
  client không được gửi `share_id`.
- `GET /s/{share_id}` không nhận NK; NK chỉ nằm sau dấu `#` trong URL:
  `http://host:port/s/{share_id}#{nk_base64url}` và phần sau `#` không gửi lên server.
  Mỗi lần server trả thành công blob `application/octet-stream` được tính đúng một
  lượt trong `used_views`. Giải mã sai khóa ở client không hoàn tác lượt đã tính.
- Server kiểm tra share còn hiệu lực trước khi đọc blob. Sau đó đọc blob đầy đủ,
  rồi mới cập nhật `used_views` bằng một câu `UPDATE` có điều kiện chống vượt hạn và
  race condition. Nếu blob không tồn tại, đọc không đầy đủ hoặc metadata blob sai,
  server trả `404` và không trừ/tăng lượt. Cả trường hợp sai khóa phía client đều
  đã tạo thành công response blob nên vẫn tính lượt.
- `404` dùng cho share không tồn tại hoặc đã hủy. `410` dùng cho share đã hết hạn
  hoặc hết `max_views`. Share hợp lệ phải có `max_views = 0` hoặc
  `used_views < max_views`.
- Response `GET /s/{share_id}` đưa `X-Note-Id` và `X-Enc-Name` trong header để client
  dùng NK trong fragment giải mã tên và blob. Header này không chứa khóa ghi chú.

- Khi xóa ghi chú, các bản ghi share và E2E liên quan trong database cũng bị xóa
