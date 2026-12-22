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

| Phương thức và đường dẫn   | Request                                            | Thành công                                            |
| -------------------------- | -------------------------------------------------- | ----------------------------------------------------- |
| `POST /api/notes`          | JSON: `id`, `enc_name`, `wrapped_nk`               | `201`, JSON `{ "id": ..., "status": "pending_blob" }` |
| `PUT /api/notes/{id}/blob` | Byte thô, `Content-Type: application/octet-stream` | `204`                                                 |
| `GET /api/notes`           | —                                                  | `200`, JSON `{ "notes": [...] }`                      |
| `GET /api/notes/{id}`      | —                                                  | `200`, JSON metadata ghi chú                          |
| `GET /api/notes/{id}/blob` | —                                                  | `200`, byte thô                                       |
| `DELETE /api/notes/{id}`   | —                                                  | `204`                                                 |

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
