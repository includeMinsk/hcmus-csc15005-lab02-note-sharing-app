# G0: Bổ sung quyết định (21/12/2026)

Tài liệu này chốt 4 điểm do TV4 nêu khi kiểm tra A0 và B1. Nó **thay thế** các đoạn tương ứng trong `G0-thiet-ke.md` (mục 5, 6, 7). Khi có mâu thuẫn, ưu tiên tài liệu này.

## 1. ID của đối tượng (`object_id`)

Vì `crypto::wrap_key` đưa `object_id` vào AAD ngay tại client, client phải biết ID **trước khi** gửi request. Do đó ID do client sinh.

| ID | Ai sinh | Dùng làm `object_id` cho |
|---|---|---|
| `user_id` | Client, lúc đăng ký | `UserKeyByKek` (`uk`), `PrivateKeyByUk` (`x25519`) |
| `note_id` | Client, lúc tạo ghi chú | `NoteKeyByUk` (`nk`) |
| `msg_id` | Client, lúc gửi gói E2E | `NoteKeyE2E` (`nk-e2e`) |
| `share_id` | **Server** (giữ nguyên G0 mục 4) | không dùng để bọc khóa |

Quy cách:
- 16 byte từ CSPRNG (`crypto::random_bytes(16)`), mã hóa `base64url` không đệm, **đúng 22 ký tự**.
- Cột CSDL là `TEXT PRIMARY KEY`.
- Server kiểm tra: đúng 22 ký tự, giải mã được, và mã hóa lại ra đúng chuỗi cũ (loại biểu diễn không chuẩn). Sai định dạng trả 400. Trùng ID trả **409** (thêm mã này vào danh sách mã lỗi).
- `share_id` vẫn do server sinh vì nó là bí mật truy cập, không được để client chọn.
- `username` vẫn là cột duy nhất nhưng chỉ là tên đăng nhập, **không** dùng làm `object_id`, nên không có rủi ro chuẩn hóa chuỗi.
- Đăng nhập: phản hồi trả thêm `user_id` cùng `wrapped_uk` và `wrapped_private_key` để client mở khóa. Server trả sai `user_id` thì chỉ khiến việc mở khóa thất bại (AuthFailed), không lộ gì.

## 2. Gói E2E: bỏ cột `nonce`

`wrap_key` trả về một mảng 60 byte `nonce(12) || ciphertext(32) || tag(16)`, nên nonce đã nằm trong đó.

Bảng `e2e_msgs` mới:

| Cột | Ý nghĩa |
|---|---|
| `id` | `msg_id`, do client sinh |
| `note_id` | ghi chú được gửi |
| `sender_id`, `recipient_id` | `user_id` của hai bên |
| `eph_pk` | khóa công khai tạm, 32 byte, base64url |
| `wrapped_nk` | NK đã bọc, 60 byte, base64url (80 ký tự) |
| `created_at` | thời điểm tạo |

Sửa G0 mục 5 bước 5 thành: "Khóa phiên bọc NK, gói gửi lên server gồm khóa công khai tạm và NK đã bọc (đã gồm nonce)."

## 3. HKDF của luồng E2E (D1)

- `ikm` = bí mật chung X25519 (32 byte).
- `salt` = `eph_pk || recipient_pk` (64 byte, đúng thứ tự này).
- `info` = chuỗi ASCII **`NoteShare/e2e/v1`** (16 byte, không có `\0`).
- Độ dài đầu ra: 32 byte, là khóa phiên.
- Bọc NK: `wrap_key(session, nk, KeyPurpose::NoteKeyE2E, msg_id)`.
- Sau khi dùng: xóa bí mật chung, khóa phiên và khóa riêng tạm bằng `SecureBytes::wipe()`.
- TV4 đặt chuỗi `info` thành một hằng số duy nhất trong module D1. Test `E2eFlowWithX25519AndHkdf` của B1 đang dùng nhãn `"nk-e2e"` làm `info`, nên đổi sang hằng này để khỏi lệch.

Phạm vi bảo vệ của lựa chọn này (ghi vào báo cáo):
- `msg_id` đã nằm trong AAD của `wrap_key`, nên gói không dùng được cho tin nhắn khác.
- Server tráo `note_id` thì NK không giải mã được blob của ghi chú kia, nên bị phát hiện.
- **Giới hạn đã biết:** người gửi không được xác thực bằng mật mã, vì khóa tạm không gắn với danh tính ai. Server có thể sửa `sender_id` mà người nhận không phát hiện được. Người nhận chỉ chắc chắn về **khóa công khai của chính mình** (qua fingerprint). Đây là hướng cải tiến (thêm chữ ký hoặc DH tĩnh), không làm trong bản này.

## 4. API cho luồng E2E

Tất cả cần JWT. Người dùng chỉ truy cập được thư của chính mình.

| Phương thức và đường dẫn | Chức năng |
|---|---|
| `POST /api/e2e/send` | Gửi gói. Thân JSON: `id` (msg_id), `note_id`, `recipient` (username), `eph_pk`, `wrapped_nk`. Server kiểm tra `notes.owner == người gọi`, tìm `recipient_id` từ username. |
| `GET /api/e2e/inbox` | Hộp thư nhận. Mỗi mục: `id`, `note_id`, `sender` (username), `eph_pk`, `wrapped_nk`, `name_enc` (tên file đã mã hóa, lấy từ `notes`), `size`, `created_at`. |
| `GET /api/e2e/inbox/{msg_id}/blob` | Tải blob mã hóa. Server kiểm tra `e2e_msgs.recipient_id == người gọi`, rồi trả file theo `notes.blob_path`. |

Quy tắc:
- Thư không phải của người gọi trả **404** (không trả 403), để không lộ sự tồn tại của thư.
- Xóa ghi chú (`C1`) xóa luôn các `e2e_msgs` liên quan và blob. Người nhận sẽ nhận 404 sau đó. Việc này mở rộng dòng "xóa ghi chú (kèm các share)" ở G0 mục 6.
- Việc kiểm tra quyền sở hữu của `C1` giữ nguyên, TV4 không sửa code của TV3.

## 5. Sửa gì trong `G0-thiet-ke.md`

| Vị trí | Sửa |
|---|---|
| Mục 5, bước 5 | Bỏ "nonce", ghi theo mục 2 ở trên |
| Mục 5, bước 4 | Thêm `info` = `NoteShare/e2e/v1` |
| Mục 6, bảng API | Thêm 3 endpoint E2E ở mục 4 ở trên. Thêm mã lỗi 409 vào quy ước chung |
| Mục 7, bảng `users`, `notes`, `shares`, `e2e_msgs` | `users.id`, `notes.id`, `e2e_msgs.id` là `TEXT` (22 ký tự). `e2e_msgs` theo mục 2 ở trên |

## 6. Ảnh hưởng tới từng người

| Người | Việc phải đổi |
|---|---|
| TV1 (A1, A2) | Khóa chính `TEXT` cho `users`, `notes`, `e2e_msgs`. Kiểm tra định dạng ID, trả 409 khi trùng. Đăng ký nhận `user_id` từ client. Đăng nhập trả `user_id`. |
| TV2 (B2) | Hàm bọc và mở khóa nhận `user_id` làm đối số. Struct đăng ký gồm `user_id` do client sinh. |
| TV3 (C1, B3) | Tạo ghi chú nhận `note_id` từ client. Xóa ghi chú xóa luôn `e2e_msgs`. |
| TV4 (D1, D2) | Hằng `info`. Gói gửi gồm `eph_pk` và `wrapped_nk`. Ba endpoint E2E. |
