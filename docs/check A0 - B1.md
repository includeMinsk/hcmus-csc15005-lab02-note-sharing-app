# Phản hồi kiểm tra A0 & B1 (liên quan đến D1 / D2) — TV4

Tài liệu này tổng hợp kết quả kiểm tra nhánh `main` (`A0` + header `B1`) và nhánh `origin/B1-crypto-impl` (`B1` đầy đủ) đối chiếu với `docs/G0-thiet-ke.md` và yêu cầu của `Lab02.pdf`, nhằm thống nhất sớm các điểm giao tiếp trước khi triển khai `A1`, `B2`, `C1`, `D1`, `D2`.

---

## 1. Đánh giá tổng quan A0 & B1

- **`A0` (CMake + vcpkg + OpenSSL 3.5.10 + `docs/build.md`)**: Thiết lập sạch sẽ, đã xác minh OpenSSL >= 3.2 hỗ trợ Argon2id và ghi lại bảng phiên bản công cụ/thư viện rất đầy đủ cho báo cáo.
- **`B1` trên nhánh `origin/B1-crypto-impl`**: Chất lượng rất tốt, tách biệt hoàn toàn OpenSSL khỏi các file `.h`, có `SecureBytes` tự xóa khóa bằng `OPENSSL_cleanse`, kiểm tra đầy đủ test vector chuẩn (NIST AES-GCM, RFC 5869 HKDF, RFC 7748 X25519, RFC 4648 Base64URL).
- **Mức độ sẵn sàng cho `D1`**: Đã có đủ 100% hàm nền tảng (`x25519_generate`, `x25519_public_from_private`, `x25519_shared_secret` có kiểm tra điểm bậc thấp/all-zero, `hkdf_sha256`, `fingerprint`, `KeyPurpose::NoteKeyE2E`, `SecureBytes::wipe`). Đề xuất **merge `B1-crypto-impl` vào `main`** sau khi nhóm chốt nhanh các điểm bên dưới.

---

## 2. Bốn điểm cần nhóm chốt thống nhất ngay (tránh lệch giao diện khi tích hợp)

### 2.1. Ai là bên sinh `object_id` (`user_id`, `note_id`, `message_id`) cho `crypto::wrap_key`?

- **Thực trạng**: Trong `crypto/include/crypto/keywrap.h`, cả 4 loại khóa bọc đều đưa `object_id` vào AAD ngay **tại client trước khi gửi request lên server**:
  - `UserKeyByKek` (`"uk"`): `id = user_id`
  - `PrivateKeyByUk` (`"x25519"`): `id = user_id`
  - `NoteKeyByUk` (`"nk"`): `id = note_id`
  - `NoteKeyE2E` (`"nk-e2e"`): `id = message_id`
- **Vấn đề**: Nếu `A1` (SQLite) để server tự sinh ID kiểu `INTEGER PRIMARY KEY AUTOINCREMENT` lúc `INSERT`, thì khi client đăng ký (`B2`), tải ghi chú (`B3`), hay gửi E2EE (`D1`/`D2`), **client chưa biết ID để truyền vào `wrap_key`**.
- **Đề xuất chốt với TV1 (`A1`/`A2`), TV2 (`B2`), TV3 (`C1`/`B3`)**:
  - Dùng ID dạng chuỗi (`TEXT PRIMARY KEY`), ví dụ 128-bit ngẫu nhiên mã hóa `base64url` (hoặc UUID) do **client tự sinh trước** rồi gửi kèm trong JSON cho `note_id` và `message_id` (server kiểm tra định dạng hợp lệ và tính duy nhất).
  - Riêng bảng `users`: dùng `username` (đã là `UNIQUE` theo `G0` Mục 7 và client đã biết ngay lúc đăng ký) làm `object_id` cho `UserKeyByKek` / `PrivateKeyByUk`, **hoặc** client sinh `user_id` (128-bit random) gửi lên khi đăng ký.

### 2.2. Đồng bộ định dạng gói E2E giữa `keywrap.h` và bảng `e2e_msgs` trong `G0-thiet-ke.md`

- **Thực trạng**:
  - `G0-thiet-ke.md` (Mục 5 & Mục 7) đang tách bảng `e2e_msgs` thành 2 cột riêng: `nonce` và `NK đã bọc`.
  - Trong khi đó, `crypto::wrap_key` (gọi `seal`) đã trả về **1 mảng 60 byte gộp sẵn `nonce(12) || ciphertext(32) || tag(16)`**, và `unwrap_key` nhận đúng 1 mảng 60 byte này.
- **Đề xuất chốt với TV1 (`A1`) & TV2 (`B1`)**:
  - Dùng thẳng `wrap_key` / `unwrap_key` theo đúng thiết kế của `keywrap.h`.
  - Bỏ cột `nonce` rời trong bảng `e2e_msgs` và JSON API của `D2`, chỉ lưu `eph_pk` (32 byte base64url) + `wrapped_nk` (60 byte base64url) — đồng nhất với `users` (`wrapped_uk`, `wrapped_private_key`) và `notes` (`wrapped_nk`).

### 2.3. Chốt chuẩn tham số `salt` và `info` của HKDF cho `D1`

- **Thực trạng**:
  - `G0-thiet-ke.md` Mục 5 bước 4 quy định: *"Khóa phiên được dẫn xuất bằng HKDF từ bí mật chung, với hai khóa công khai làm salt và một nhãn mục đích."*
  - Trong `test/crypto/test_keywrap.cpp` (test `E2eFlowWithX25519AndHkdf`), TV2 đang minh họa:
    - `salt = eph_pk || recipient_pk` (64 byte, thứ tự cố định)
    - `info = "nk-e2e"`
    - `wrap_key(session, nk, KeyPurpose::NoteKeyE2E, msg_id)`
- **Đề xuất chốt với TV2 (người review `D1`)**:
  - Giữ cố định `salt = eph_pk || recipient_pk` (64 byte) để cả đầu gửi và đầu nhận tính khớp nhau.
  - Chọn 1 trong 2 phương án cho `info` của HKDF:
    - **Phương án A (khuyên dùng — chặt hơn về ngữ cảnh)**: `info = "NoteShare/e2e/v1\0" || note_id || "\0" || sender_id || "\0" || recipient_id`. Không thêm bảng hay cột mới (3 trường này đã có sẵn trong `e2e_msgs`), nhưng ngăn được server độc hại sửa cột `note_id` hoặc giả mạo `sender_id` trong DB.
    - **Phương án B (tối giản)**: `info = "NoteShare/e2e/v1"` (hoặc `"nk-e2e"`). Đơn giản nhất; nếu server tráo `note_id` thì vẫn bị phát hiện ở bước giải mã blob bằng GCM tag (chỉ không phát hiện được nếu server sửa `sender_id`).

### 2.4. Bổ sung API tải blob mã hóa cho người nhận E2EE (`D2` & `C1`)

- **Thực trạng**: Trong `G0-thiet-ke.md` Mục 6, nhóm ghi chú có API tải blob về (cho chủ sở hữu), còn nhóm đầu-cuối mới ghi *"Gửi gói E2E, xem hộp thư nhận"*, **chưa nêu rõ người nhận E2EE gọi endpoint nào để tải file blob mã hóa** của ghi chú được gửi tới.
- **Đề xuất chốt với TV1 (`A1`) & TV3 (`C1`)**:
  - TV4 bổ sung luôn endpoint `GET /api/e2e/inbox/{msg_id}/blob` (yêu cầu JWT; server kiểm tra `e2e_msgs.recipient_id == current_user`, rồi trả về file blob theo `notes.blob_path`), để phần quyền sở hữu trong `C1` của TV3 giữ nguyên không phải sửa chéo.

---

## 3. Một vài góp ý nhỏ về lập trình an toàn (Secure Coding) trên nhánh `origin/B1-crypto-impl`

Các điểm sau đều nhỏ, không ảnh hưởng kiến trúc, nhưng chỉnh sớm sẽ chặt hơn về yêu cầu lập trình an toàn C++ của `Lab02.pdf`:

1. **`crypto/src/aead.cpp` (`aead_decrypt_raw`)**: Khi `EVP_DecryptFinal_ex` báo sai Tag (`AuthFailed`), bộ đệm `out` trước đó đã bị `EVP_DecryptUpdate` ghi bản rõ chưa xác thực vào. Nên thêm `secure_wipe(out, pt_len)` ngay trước khi ném `ErrorCode::AuthFailed` để đảm bảo không sót dữ liệu chưa xác thực trong bộ nhớ (đặc biệt khi gọi qua `aead_decrypt` trả `Bytes`).
2. **`crypto/src/util.cpp` (`fingerprint`)**: Hiện chưa kiểm tra `public_key.size() == kX25519KeySize` (32 byte). Nên kiểm tra kích thước 32 byte (hoặc ghi rõ trong comment `primitives.h` là phải truyền raw 32 byte chứ không truyền chuỗi base64url) để tránh gọi nhầm tạo ra fingerprint sai.
3. **`crypto/src/chunked.cpp` (`encrypt_stream` / `decrypt_stream`)**:
   - Nên thêm kiểm tra `if (in.bad()) detail::fail(ErrorCode::InternalError, "input stream read failed");` sau `read_some(...)` để phân biệt hết file bình thường (EOF) với lỗi đọc đĩa vật lý (`badbit`).
   - *Lưu ý chung cho TV3 (`B3`) và TV4 (`D2`) khi gọi `decrypt_stream`*: Vì dữ liệu giải mã được ghi dần từng khối ra `out` trước khi xác thực khối cuối, phía client cần ghi ra **file tạm** rồi chỉ đổi tên thành file đích sau khi `decrypt_stream` thành công; nếu ném `AuthFailed` thì xóa ngay file tạm.
4. **`crypto/src/random.cpp` (`random_bytes` / `random_secure`)**: Nên kiểm tra `n > static_cast<std::size_t>(INT_MAX)` trước khi ép kiểu sang `int` cho `RAND_bytes` (tương tự `check_len` trong `aead.cpp`).

---

## 4. Bước tiếp theo đề xuất

1. Nhóm xác nhận nhanh 4 điểm ở **Mục 2** (chỉ cần chốt 1 dòng cho mỗi ý) và cập nhật ngắn vào `docs/G0-thiet-ke.md` nếu đổi schema `e2e_msgs` / ID.
2. TV2 xem 4 góp ý nhỏ ở **Mục 3** rồi merge `B1-crypto-impl` vào `main`.
3. Ngay khi `B1-crypto-impl` merge (hoặc chốt xong Mục 2.1 – 2.3), TV4 sẽ tách nhánh triển khai `D1` (lớp giao thức E2E + unit test) để kịp gửi TV2 review ngày 23/12.

