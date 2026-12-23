# D2: Đặc tả API khóa công khai và chia sẻ đầu-cuối (E2EE)

Tài liệu này quy định các route HTTP phía server thuộc công việc **D2** theo `docs/G0-thiet-ke.md` (mục 5, 6) và `docs/G0-chot-quyet-dinh-v2.md` (mục 1, 2, 4). Phần lệnh CLI gửi/nhận và đối chiếu fingerprint ở phía client sẽ ghép vào khung `A3`.

Tất cả các route dưới đây đều yêu cầu xác thực JWT hợp lệ. Module nhận hàm `server_api::Authenticator` từ bên ngoài (tương tự `C1`) để vừa kiểm thử độc lập, vừa nối trực tiếp với middleware JWT của `A2`.

## Các route

| Phương thức và đường dẫn | Request | Thành công |
|---|---|---|
| `GET /api/users/{username}/public-key` | — | `200`, JSON `{ "user_id", "username", "public_key" }` |
| `POST /api/e2e/send` | JSON: `id`, `note_id`, `recipient`, `eph_pk`, `wrapped_nk` | `201`, JSON `{ "id", "note_id", "recipient", "created_at" }` |
| `GET /api/e2e/inbox` | — | `200`, JSON `{ "messages": [...] }` |
| `GET /api/e2e/inbox/{msg_id}/blob` | — | `200`, byte thô (`application/octet-stream`) |

### Chi tiết dữ liệu trả về

1. **`GET /api/users/{username}/public-key`**:
   - Trả về `user_id` (22 ký tự base64url chuẩn), `username`, và `public_key` (43 ký tự base64url chuẩn = 32 byte khóa công khai X25519).
   - Server **không** tự tính sẵn fingerprint trong phản hồi: client bắt buộc giải mã `public_key` và tự tính `SHA-256` cục bộ qua `crypto::fingerprint` / `crypto::verify_fingerprint` vì server không đáng tin.
2. **`POST /api/e2e/send`**:
   - `id` (`msg_id`) do client lấy từ `E2eEnvelope.msg_id` (22 ký tự base64url chuẩn, đã ràng buộc trong AAD của `wrapped_nk`).
   - `eph_pk`: khóa công khai tạm X25519 (43 ký tự base64url chuẩn = 32 byte, khác toàn 0).
   - `wrapped_nk`: khóa ghi chú đã bọc bằng khóa phiên (80 ký tự base64url chuẩn = 60 byte `nonce || ciphertext || tag`).
   - Server kiểm tra ghi chú `note_id` thuộc quyền sở hữu của người gọi (`notes.owner_id == caller_id`) và đã tải blob hoàn tất (`size_bytes >= 0`), sau đó tìm `recipient_id` theo `recipient` (`username`).
3. **`GET /api/e2e/inbox`**:
   - Trả về danh sách các gói gửi tới người gọi (chỉ gồm các ghi chú đã tải blob hoàn tất), sắp xếp theo `created_at` giảm dần.
   - Mỗi phần tử trong `messages` gồm: `id`, `note_id`, `sender` (`username` người gửi), `eph_pk`, `wrapped_nk`, `name_enc` (tên file đã mã hóa từ `notes.enc_name`), `size` (`notes.size_bytes`), `created_at`.
4. **`GET /api/e2e/inbox/{msg_id}/blob`**:
   - Chỉ cho phép người nhận (`e2e_msgs.recipient_id == caller_id`) tải file blob mã hóa tương ứng với ghi chú của gói `msg_id`, tách biệt hoàn toàn với kiểm tra chủ sở hữu của `C1`.

## Kiểm tra dữ liệu và mã lỗi

- Mọi lỗi trả JSON thống nhất `{ "error": "<code>", "message": "<message>" }`.
- Chưa xác thực hoặc danh tính không hợp lệ: `401`.
- Sai `Content-Type` ở `POST /api/e2e/send` (khác `application/json`): `415`.
- `username` không hợp lệ (ngoài `3..64` ký tự `[a-zA-Z0-9_.-]`), `id`/`note_id`/`msg_id` không phải canonical ID 22 ký tự, `eph_pk` sai định dạng hoặc toàn 0, `wrapped_nk` không phải 80 ký tự base64url chuẩn: `400`.
- Trùng `id` (`msg_id`) khi gửi gói E2E: `409`.
- Không tìm thấy `username` người nhận, không tìm thấy ghi chú của người gửi (hoặc ghi chú của người khác / chưa upload blob), hoặc gói `msg_id` không tồn tại / không thuộc hộp thư của người gọi: **`404`** (không trả `403` để tránh lộ sự tồn tại của ghi chú hay thư của người khác).
- Lỗi truy vấn cơ sở dữ liệu ở cả bốn route: `500` (`database_error`), không trả `404` để client không hiểu nhầm là dữ liệu đã bị xóa.
- Blob bị mất hoặc sai kích thước so với `notes.size_bytes`: `404` (`blob_not_found`).
- Khi chủ sở hữu xóa ghi chú qua `DELETE /api/notes/{id}` (`C1`), ràng buộc `ON DELETE CASCADE` tự động xóa các bản ghi `e2e_msgs` liên quan cùng file blob trên đĩa; người nhận truy cập sau đó sẽ nhận `404`.
