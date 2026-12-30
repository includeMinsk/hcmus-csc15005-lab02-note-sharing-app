# A2: API xác thực

Áp dụng cho `server/auth.cpp`. Dữ liệu trao đổi là JSON. Các giá trị nhị phân dùng base64url không đệm, dạng chuẩn.

## 1. Biến môi trường

| Biến | Bắt buộc | Dùng để |
|---|---|---|
| `SERVER_PEPPER` | Có, ít nhất 32 byte | Pepper cho Argon2id phía server và tạo salt giả |
| `JWT_SECRET` | Có, ít nhất 32 byte | Khóa ký JWT (HS256) |

Thiếu hoặc ngắn hơn 32 byte thì server không khởi động.

Lưu ý:

- Đổi `SERVER_PEPPER` sẽ làm **mọi tài khoản đã đăng ký không đăng nhập được**. Phải giữ nguyên giá trị khi dùng lại cùng database.
- Đổi `JWT_SECRET` sẽ làm mọi token đang dùng mất hiệu lực.
- Không commit hai giá trị này lên Git.

Tạo và lưu cho tài khoản Windows hiện tại (PowerShell), sau đó mở lại terminal:

```powershell
foreach ($name in "SERVER_PEPPER", "JWT_SECRET") {
  $bytes = New-Object byte[] 32
  [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
  [Environment]::SetEnvironmentVariable($name, [Convert]::ToBase64String($bytes), "User")
}
```

Biến tùy chọn: `SERVER_HOST` (mặc định `127.0.0.1`), `SERVER_PORT` (`8080`), `DB_PATH` (`data/notes.db`), `BLOB_DIR` (`data/blobs`).

## 2. Định dạng lỗi

```json
{ "error": "ma_loi", "message": "Mô tả lỗi" }
```

## 3. `GET /api/auth/salt?username=...`

Không cần đăng nhập. Client gọi trước khi đăng nhập.

Thành công `200`:

```json
{ "salt": "...", "kdf_m_kib": 65536, "kdf_t": 3, "kdf_p": 1 }
```

Username không tồn tại vẫn trả `200`, với salt giả ổn định theo username và tham số mặc định.

Lỗi: `400 invalid_request` (thiếu hoặc sai `username`), `500 internal_error`.

## 4. `POST /api/auth/register`

Không cần đăng nhập.

| Trường | Bắt buộc | Quy định |
|---|---|---|
| `user_id` | Có | Client sinh, 16 byte (22 ký tự) |
| `username` | Có | 3 đến 64 ký tự: chữ không dấu, số, `_`, `.`, `-` |
| `salt` | Có | Đúng 16 byte |
| `auth_key` | Có | 32 byte |
| `public_key` | Có | X25519, 32 byte, không được toàn 0 |
| `wrapped_uk` | Có | 60 byte (80 ký tự) |
| `wrapped_private_key` | Có | 60 byte (80 ký tự) |
| `kdf_m_kib` | Không, mặc định 65536 | Số nguyên, 65536 đến 1048576 |
| `kdf_t` | Không, mặc định 3 | Số nguyên, 3 đến 16 |
| `kdf_p` | Không, mặc định 1 | Số nguyên, 1 đến 8 |

Trường KDF có mặt nhưng sai kiểu, vượt `uint32` hoặc ngoài khoảng thì bị từ chối, không thay bằng mặc định.

Thành công `201`:

```json
{ "user_id": "...", "username": "alice" }
```

| Mã HTTP | `error` | Khi nào |
|---|---|---|
| 400 | `invalid_json` | Body không phải JSON |
| 400 | `missing_fields` | Thiếu hoặc sai kiểu trường chuỗi bắt buộc |
| 400 | `invalid_kdf_params` | Tham số KDF không hợp lệ |
| 400 | `invalid_user_id` | `user_id` sai định dạng |
| 400 | `invalid_username` | `username` sai định dạng |
| 400 | `invalid_encoding` | Salt hoặc khóa sai định dạng, kích thước |
| 409 | `duplicate_user_id` | `user_id` đã tồn tại |
| 409 | `duplicate_username` | `username` đã tồn tại |
| 409 | `conflict` | Trùng dữ liệu khác |
| 500 | `internal_error` | Không tạo được tài khoản |

## 5. `POST /api/auth/login`

Body:

```json
{ "username": "alice", "auth_key": "..." }
```

Thành công `200`:

```json
{ "token": "...", "user_id": "...", "wrapped_uk": "...", "wrapped_private_key": "..." }
```

| Mã HTTP | `error` | Khi nào |
|---|---|---|
| 400 | `invalid_json`, `missing_fields`, `invalid_username`, `invalid_auth_key` | Request sai định dạng |
| 401 | `invalid_credentials` | Sai mật khẩu hoặc user không tồn tại |
| 500 | `internal_error` | Lỗi database hoặc dữ liệu xác thực bị hỏng |

User không tồn tại vẫn chạy Argon2id trước khi trả `401`, để thời gian phản hồi không làm lộ username.

## 6. Token

- JWT ký HS256, hiệu lực 1 giờ, gồm `sub` (là `user_id`), `iat`, `exp`, `jti`.
- Gửi kèm header `Authorization: Bearer <token>`.
- Token thiếu, sai hoặc hết hạn ở route bắt buộc đăng nhập trả `401`.

## 7. Giới hạn đã biết

`register` trả `409 duplicate_username`, nên vẫn có thể dò xem một username đã được đăng ký hay chưa.