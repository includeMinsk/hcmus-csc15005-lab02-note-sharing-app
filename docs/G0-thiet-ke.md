# G0: Các quyết định thiết kế chung (Lab02)

Tài liệu này tổng hợp những điều cả nhóm cần chốt trước khi bắt đầu code. Mỗi mục ghi quyết định đề xuất, lý do, và người chịu trách nhiệm.

## 1. Mô hình đe dọa

- Server là bên không đáng tin: có thể bị chiếm quyền hoặc tò mò, nhưng vẫn trả lời đúng giao thức.
- Server không bao giờ thấy: mật khẩu, khóa ghi chú, tên file gốc, nội dung gốc.
- Câu này là cơ sở cho mọi quyết định bên dưới và là phần mở đầu của báo cáo.

## 2. Phân cấp khóa

| Khóa | Nguồn gốc | Dùng để | Rời client? |
|---|---|---|---|
| MK | Argon2id(mật khẩu, salt người dùng) | Gốc để dẫn xuất hai khóa dưới | Không |
| auth_key | HKDF(MK, nhãn "auth") | Gửi lên server để đăng nhập | Có |
| KEK | HKDF(MK, nhãn "kek") | Bọc UK | Không |
| UK (khóa kho) | 32 byte ngẫu nhiên, được KEK bọc | Bọc khóa riêng X25519 và các NK | Chỉ dạng đã bọc |
| NK (khóa ghi chú) | 32 byte ngẫu nhiên, mỗi ghi chú một khóa | Mã hóa nội dung và tên file | Chỉ dạng đã bọc, hoặc nằm sau `#` trong URL chia sẻ |

Quyết định chính:
- Tách `auth_key` và KEK bằng hai nhãn HKDF khác nhau. Nếu dùng chung, server suy ra được khóa giải mã.
- Có UK để đổi mật khẩu chỉ cần bọc lại UK, không phải bọc lại từng ghi chú.
- Server coi `auth_key` như mật khẩu: băm lại bằng Argon2id với salt riêng và pepper (đáp ứng yêu cầu salting/peppering của đề).
- Cần endpoint lấy salt trước khi đăng nhập. Với username không tồn tại, trả salt giả suy ra từ pepper để không lộ ai có tài khoản.
- Tham số Argon2id phía client: bộ nhớ 64 MiB, 3 vòng, 1 luồng. Phía server nhẹ hơn: 19 MiB, 2 vòng, 1 luồng. Lưu tham số trong DB để nâng cấp sau.

Người chốt: TV2 (B2) và TV1 (A2).

## 3. Định dạng mã hóa

**Ghi chú (AES-256-GCM, chia khối):**
- Header gồm: mã nhận dạng định dạng, phiên bản, kích thước khối, tiền tố nonce ngẫu nhiên 8 byte.
- Khối tối đa 64 KiB. Nonce mỗi khối = tiền tố nonce + bộ đếm khối (tổng 12 byte), không bao giờ lặp.
- Dữ liệu xác thực kèm (AAD) của mỗi khối gồm header, chỉ số khối và cờ "khối cuối". Nhờ vậy kẻ tấn công không thể cắt bớt, đảo thứ tự hay ghép khối.

**Bọc khóa:**
- Cấu trúc: nonce ngẫu nhiên, ciphertext, tag.
- AAD gồm nhãn mục đích và ID đối tượng, để khóa bọc không bị đem sang ghi chú hoặc mục đích khác.

**Mã hóa văn bản:** base64url không đệm trong JSON và URL. Blob ghi chú gửi dạng nhị phân.

Người chốt: TV2 (B1, B2).

## 4. Chia sẻ qua URL tạm thời

- Dạng URL: địa chỉ server, đường dẫn `/s/` kèm `share_id`, rồi dấu `#` và NK dạng base64url.
- `share_id` là số ngẫu nhiên 128 bit, tách biệt với ID ghi chú.
- Phần sau `#` không bao giờ gửi lên server, nên server không có NK. Lệnh mở URL tải blob rồi giải mã tại client.
- Metadata ở server: thời hạn, số lượt truy cập tối đa, số lượt đã dùng, yêu cầu đăng nhập, cờ hủy.
- Việc kiểm tra điều kiện và tăng lượt truy cập phải thực hiện trong một thao tác duy nhất ở CSDL, để hai request đồng thời không vượt giới hạn.
- Mã lỗi: 404 khi không tồn tại hoặc đã hủy, 410 khi hết hạn hoặc hết lượt.

Người chốt: TV3 (C2, C3a).

## 5. Chia sẻ đầu-cuối giữa hai người dùng

1. Người gửi lấy khóa công khai X25519 của người nhận từ server.
2. Hai bên so sánh fingerprint (băm SHA-256 của khóa công khai) qua kênh ngoài, vì server có thể đưa khóa giả.
3. Người gửi tạo cặp khóa X25519 tạm thời và tính bí mật chung với khóa công khai của người nhận.
4. Khóa phiên được dẫn xuất bằng HKDF từ bí mật chung, với hai khóa công khai làm salt và một nhãn mục đích.
5. Khóa phiên bọc NK, gói gửi lên server gồm khóa công khai tạm, nonce và NK đã bọc.
6. Người gửi xóa ngay khóa riêng tạm, bí mật chung và khóa phiên. Người nhận tính lại khóa phiên bằng khóa riêng dài hạn, giải mã, rồi xóa khóa phiên. Điều này đáp ứng yêu cầu "khóa phiên bị hủy sau khi sử dụng".

Người chốt: TV4 (D1, D2), TV2 review.

## 6. Danh sách API

| Nhóm | Chức năng | Cần đăng nhập |
|---|---|---|
| Tài khoản | Lấy salt và tham số KDF | Không |
| Tài khoản | Đăng ký (gửi salt, `auth_key`, khóa công khai, UK đã bọc, khóa riêng đã bọc) | Không |
| Tài khoản | Đăng nhập, nhận JWT | Không |
| Tài khoản | Lấy khóa công khai của người dùng khác | Có |
| Ghi chú | Tạo siêu dữ liệu, tải blob lên | Có |
| Ghi chú | Liệt kê, xem siêu dữ liệu, tải blob về | Có |
| Ghi chú | Xóa ghi chú (kèm các share) | Có |
| Chia sẻ | Tạo share (thời hạn, số lượt, yêu cầu đăng nhập) | Có |
| Chia sẻ | Hủy share | Có |
| Chia sẻ | Tải blob theo `share_id` | Tùy cấu hình share |
| Đầu-cuối | Gửi gói E2E, xem hộp thư nhận | Có |

Quy ước chung:
- Dữ liệu trao đổi dạng JSON, riêng blob là nhị phân.
- Lỗi luôn có mã lỗi và thông điệp, kèm mã HTTP đúng (400, 401, 403, 404, 410).
- JWT dùng HS256, hiệu lực 1 giờ, có `sub`, `iat`, `exp`, `jti`. Secret đọc từ biến môi trường, không đưa vào mã nguồn.

Người chốt: TV1 (A1, A2).

## 7. Lược đồ CSDL

| Bảng | Các trường chính |
|---|---|
| users | id, username (duy nhất), salt, tham số KDF, hash của `auth_key`, khóa công khai, UK đã bọc, khóa riêng đã bọc, thời điểm tạo |
| notes | id, chủ sở hữu, tên đã mã hóa, NK đã bọc, kích thước, đường dẫn blob, thời điểm tạo |
| shares | id, ghi chú, thời hạn, số lượt tối đa, số lượt đã dùng, yêu cầu đăng nhập, cờ hủy |
| e2e_msgs | id, ghi chú, người gửi, người nhận, khóa công khai tạm, nonce, NK đã bọc, thời điểm tạo |

- Blob lưu thành file trên đĩa, không nhét vào SQLite.
- Chốt đủ các cột của `shares` ngay ở G0 để C3a không phải sửa lược đồ của A1.

## 8. Công cụ và quy ước chung

| Hạng mục | Quyết định |
|---|---|
| Chuẩn C++ | C++17, một trình biên dịch thống nhất (GCC, Clang hoặc MSVC), ghi vào báo cáo |
| Quản lý thư viện | vcpkg, ghim phiên bản bằng baseline cố định để 4 máy cài giống nhau |
| Thư viện | cpp-httplib, SQLite3, jwt-cpp, CLI11, nlohmann-json, GoogleTest, OpenSSL (hoặc libsodium) |
| Argon2id | OpenSSL chỉ hỗ trợ từ 3.2. A0 kiểm tra ngay ngày 1, nếu không đạt thì chuyển sang libsodium cho cả nhóm |
| Thư viện `crypto` | Chỉ công khai kiểu dữ liệu byte chuẩn, cách báo lỗi thống nhất, khóa nhạy cảm tự xóa khi hủy đối tượng |
| Git | Nhánh `main` cộng nhánh theo mã việc, merge qua pull request, mỗi PR có một người review |
| Thư mục | `client`, `server`, `crypto`, `test`, `docs` |

## 9. Việc cần làm sau buổi G0

| Việc | Người | Hạn |
|---|---|---|
| Công bố file header của thư viện `crypto` (hàm băm mật khẩu, HKDF, số ngẫu nhiên, AES-GCM, X25519, xóa khóa) | TV2 | Ngày 1 |
| Viết đặc tả API và lược đồ CSDL theo mục 6, 7 | TV1 | Ngày 1 đến 2 |
| Kiểm tra phiên bản OpenSSL trong vcpkg trên cả 4 máy, chốt OpenSSL hay libsodium | TV1 (A0) | Ngày 1 |
| Dựng khung CMake build được trên 4 máy | TV1 (A0) | Ngày 3 |
| Thống nhất mốc nộp từng tuần | Cả nhóm | Trong buổi G0 |

## 10. Câu hỏi còn mở

- Ghi chú có cần mã hóa cả tên file không? (Đề xuất: có, tên nằm trong siêu dữ liệu đã mã hóa.)
- Giới hạn kích thước file tối đa là bao nhiêu? (Đề xuất: 50 MB cho bản demo.)
- Có hỗ trợ đổi mật khẩu không? (Nhờ có UK thì làm được, nhưng có thể đưa vào mục "cải tiến tương lai" nếu thiếu thời gian.)
- Share yêu cầu đăng nhập thì người nhận phải đăng nhập tài khoản bất kỳ hay đúng một người? (Đề xuất: tài khoản bất kỳ, chia sẻ cho đúng một người đã có luồng đầu-cuối.)
