# G0: Thiết kế hệ thống (bản chốt)

Tài liệu này là bản thiết kế cuối cùng của Lab02. Đặc tả chi tiết từng nhóm API nằm ở `A2-auth-api.md`, `C1-api.md`, `D2-api.md`, `C3b-cleanup.md`; lệnh CLI ở `A3-cli.md`, `D2-cli.md`; phiên bản công cụ ở `build.md`.

## 1. Mô hình đe dọa

- Server **không đáng tin**: có thể tò mò hoặc bị chiếm quyền, có thể sửa, xóa, tráo dữ liệu đang lưu, nhưng vẫn trả lời đúng giao thức.
- Server **không bao giờ thấy**: mật khẩu, khóa chủ, khóa bọc khóa, khóa kho, khóa riêng X25519, khóa ghi chú dạng rõ, tên tệp gốc, nội dung gốc.
- Server **thấy**: tên đăng nhập, salt, tham số KDF, `auth_key` (chỉ lưu bản băm lại), khóa công khai, các khóa đã bọc, kích thước blob, thời điểm tạo, quan hệ gửi nhận giữa người dùng, hạn dùng, số lượt và cờ của link chia sẻ.
- Server **có thể** từ chối phục vụ, xóa dữ liệu, dò xem tên đăng nhập nào tồn tại, hoặc đưa khóa công khai giả. Khóa giả được chặn bằng đối chiếu fingerprint ở client (mục 6).
- **Ngoài phạm vi:** máy client bị chiếm quyền, TLS cho kênh truyền (bản demo chạy HTTP trên localhost), xác thực người gửi trong chia sẻ đầu-cuối.

## 2. Phân cấp khóa

| Khóa | Nguồn gốc | Dùng để | Rời client? |
|---|---|---|---|
| MK | Argon2id(mật khẩu UTF-8, salt 16 byte ngẫu nhiên của người dùng) | Gốc để dẫn xuất hai khóa dưới | Không |
| `auth_key` | HKDF-SHA256(MK, nhãn `auth`), 32 byte | Gửi lên server để đăng nhập | Có |
| KEK | HKDF-SHA256(MK, nhãn `kek`), 32 byte | Bọc UK | Không |
| UK (khóa kho) | 32 byte ngẫu nhiên, KEK bọc | Bọc khóa riêng X25519 và các NK | Chỉ dạng đã bọc |
| Khóa riêng X25519 | Sinh lúc đăng ký, UK bọc | Nhận ghi chú đầu-cuối | Chỉ dạng đã bọc |
| NK (khóa ghi chú) | 32 byte ngẫu nhiên, mỗi ghi chú một khóa | Mã hóa nội dung và tên tệp | Chỉ dạng đã bọc, hoặc nằm sau dấu `#` trong link chia sẻ |

Quyết định:
- Tách `auth_key` và KEK bằng hai nhãn HKDF khác nhau. Nếu dùng chung, server suy ra được khóa giải mã.
- Có UK để sau này đổi mật khẩu chỉ cần bọc lại UK, không phải bọc lại từng ghi chú (chức năng đổi mật khẩu chưa cài đặt).
- Server coi `auth_key` như mật khẩu: băm lại bằng Argon2id với salt riêng của server, và pepper (lấy từ biến môi trường `SERVER_PEPPER`) làm bí mật bổ sung. Tham số này lưu trong CSDL để nâng cấp sau.
- Tham số Argon2id: client 64 MiB, 3 vòng, 1 luồng; server 19 MiB, 2 vòng, 1 luồng.
- Client **chỉ chấp nhận** tham số KDF do server trả về nếu nằm trong khoảng 64 MiB đến 1 GiB, 3 đến 16 vòng, 1 đến 8 luồng. Ngoài khoảng thì từ chối đăng nhập, để server độc hại không hạ cấp tham số (làm `auth_key` và KEK dễ bị dò) hay đưa tham số quá lớn làm treo client. Server áp dụng cùng khoảng khi đăng ký.
- Client lấy salt và tham số bằng một request riêng trước khi đăng nhập. Với tên đăng nhập không tồn tại, server trả salt giả ổn định theo tên (suy ra từ pepper) và vẫn chạy Argon2id trước khi trả `401`, nên không lộ tài khoản nào tồn tại qua nội dung hay thời gian phản hồi.
- Mật khẩu dùng nguyên các byte UTF-8 nhập vào, chưa chuẩn hóa Unicode (xem mục 11).

## 3. Định dạng mã hóa

### 3.1 Nội dung ghi chú (AES-256-GCM, chia khối)

- Tệp mã hóa = header 17 byte rồi các khối. Header gồm: dấu nhận dạng `NOTE` (4 byte), phiên bản 1 (1 byte), kích thước khối (4 byte, big-endian), tiền tố nonce ngẫu nhiên (8 byte).
- Mỗi khối mã hóa tối đa 64 KiB bản rõ, cộng 16 byte thẻ xác thực. Mọi khối trừ khối cuối phải đủ 64 KiB; khối cuối từ 0 đến 64 KiB (tệp rỗng là một khối cuối rỗng).
- Nonce của khối = tiền tố nonce (8 byte) + chỉ số khối (4 byte, big-endian), tổng 12 byte, không bao giờ lặp trong một tệp. Tiền tố mới cho mỗi tệp.
- Dữ liệu xác thực kèm (AAD) của mỗi khối gồm toàn bộ header, chỉ số khối và cờ "khối cuối". Nhờ đó kẻ tấn công không thể cắt bớt, đảo thứ tự hay ghép khối từ tệp khác.
- Chi phí dung lượng: 17 byte header cộng 16 byte mỗi khối, khoảng 0,024% với khối đầy.

### 3.2 Tên tệp

Tên gốc (UTF-8) mã hóa bằng NK với AES-256-GCM, nonce ngẫu nhiên 12 byte được ghép phía trước kết quả. AAD gồm nhãn `NoteShare/name/v1`, một byte 0 và `note_id`, nên bản mã tên không dùng được cho ghi chú khác. Kết quả lưu ở trường `enc_name` dạng base64url.

### 3.3 Bọc khóa

Kết quả là 60 byte: nonce ngẫu nhiên 12 byte, khóa 32 byte đã mã hóa, thẻ 16 byte. AAD gồm nhãn `NoteShare/keywrap/v1`, nhãn mục đích và ID đối tượng, ngăn cách bằng byte 0:

| Mục đích | Nhãn | Khóa bọc | ID đối tượng |
|---|---|---|---|
| UK | `uk` | KEK | `user_id` |
| Khóa riêng X25519 | `x25519` | UK | `user_id` |
| NK của ghi chú | `nk` | UK | `note_id` |
| NK trong gói đầu-cuối | `nk-e2e` | Khóa phiên | `msg_id` |

Vì ID nằm trong AAD, khóa đã bọc không thể đem sang đối tượng hay mục đích khác.

### 3.4 Mã hóa văn bản

Mọi giá trị nhị phân trong JSON và URL dùng base64url không đệm, **dạng chuẩn** (các bit thừa phải bằng 0, nên mỗi chuỗi nhị phân chỉ có một cách biểu diễn). Blob ghi chú truyền dạng nhị phân thô.

## 4. ID đối tượng

| ID | Ai sinh | Định dạng |
|---|---|---|
| `user_id`, `note_id`, `msg_id` | **Client** | 16 byte ngẫu nhiên, base64url chuẩn, đúng 22 ký tự |
| `share_id` | Server | 128 bit ngẫu nhiên, client không chọn được |

- ID do client sinh vì nó nằm trong AAD của khóa bọc, nên client phải biết trước khi gửi request.
- ID sinh mới **không bao giờ bắt đầu bằng `-`**, để dùng được làm đối số dòng lệnh. Các ID cũ bắt đầu bằng `-` vẫn hợp lệ, server vẫn chấp nhận; khi dùng trong CLI thì thêm `--` trước ID.
- Server kiểm tra ID đúng 22 ký tự và là base64url chuẩn (sai: `400`), ID trùng trả `409`.
- Tên đăng nhập (`username`) dài 3 đến 64 ký tự, gồm chữ không dấu, số, `_`, `.`, `-`; không dùng làm ID khóa.

## 5. Chia sẻ qua link tạm thời

- Dạng link: `http://host:port/s/<share_id>#<NK base64url>`. Phần sau `#` không bao giờ gửi lên server, nên server không có NK. Client tải blob rồi tự giải mã.
- Tạo link: chỉ chủ ghi chú (đã tải blob xong) được tạo. Tham số: `expires_in` bắt buộc, 1 đến 2.592.000 giây (30 ngày); `max_views` tùy chọn, 0 đến 1.000.000, trong đó 0 là không giới hạn; `require_auth` tùy chọn, mặc định tắt.
- Mở link (`GET /s/<share_id>`): trả blob mã hóa kèm hai header `X-Note-Id` và `X-Enc-Name`; hai giá trị này không chứa khóa.

| Mã | Ý nghĩa |
|---|---|
| `200` | Thành công, tính một lượt |
| `401` | Link yêu cầu đăng nhập (`require_auth`) nhưng thiếu token hợp lệ. Chấp nhận bất kỳ tài khoản hợp lệ |
| `404` | Không tồn tại, đã hủy, đã bị dọn, ID sai định dạng hoặc thiếu blob |
| `410` | Hết hạn hoặc hết lượt. Được xét trước khi kiểm tra đăng nhập |

- Server kiểm tra điều kiện, đọc đủ blob, rồi mới tăng số lượt bằng **một câu cập nhật có điều kiện** trong CSDL. Nhờ đó nhiều request đồng thời không vượt `max_views`. Chỉ phản hồi `200` được tính lượt.
- Hủy link: chủ ghi chú hủy; hủy lại link đã hủy vẫn trả `204`.
- Dọn dữ liệu hết hạn (C3b): một luồng nền xóa link khi `expires_at` cộng thời gian giữ thêm đã qua. Chạy một lần lúc khởi động rồi lặp lại theo chu kỳ. Mặc định 60 giây một lần, giữ thêm 24 giờ (để người mở link nhận `410` thay vì `404`); cấu hình bằng `CLEANUP_INTERVAL_SEC` và `CLEANUP_GRACE_SEC`. Việc chặn truy cập không phụ thuộc luồng này. Ghi chú, blob và thư đầu-cuối không có thời hạn nên không bị dọn.

## 6. Chia sẻ đầu-cuối giữa hai người dùng

1. Người gửi lấy khóa công khai X25519 của người nhận từ server.
2. Client **tự tính fingerprint** (SHA-256 của khóa công khai thô) và đối chiếu, vì server có thể đưa khóa giả. Lần đầu: hiển thị fingerprint và hỏi người dùng (hoặc nhận `--fingerprint` do người nhận cung cấp qua kênh ngoài); khóa được lưu cục bộ theo cặp (server, tên người dùng). Lần sau khóa trùng thì tiếp tục; khóa **thay đổi** thì dừng và chỉ cho đi tiếp khi người dùng xác nhận lại bằng fingerprint mới.
3. Người gửi tạo cặp khóa X25519 tạm và tính bí mật chung với khóa công khai của người nhận.
4. Khóa phiên (32 byte) = HKDF-SHA256 với: nguyên liệu khóa là bí mật chung; salt là `khóa công khai tạm || khóa công khai người nhận` (64 byte, đúng thứ tự); thông tin ngữ cảnh là chuỗi `NoteShare/e2e/v1`.
5. Khóa phiên bọc NK (nhãn `nk-e2e`, ID là `msg_id`). Gói gửi lên server gồm: `msg_id`, `note_id`, người nhận, khóa công khai tạm (32 byte) và NK đã bọc (60 byte, đã gồm nonce).
6. Người gửi xóa ngay khóa riêng tạm, bí mật chung và khóa phiên. Người nhận tính lại khóa phiên bằng khóa riêng dài hạn của mình (khóa công khai của chính mình được tính từ khóa riêng, không lấy từ server), giải mã NK, rồi xóa khóa phiên. Việc này đáp ứng yêu cầu "khóa phiên bị hủy sau khi sử dụng".
7. Người nhận tải blob qua hộp thư (chỉ người nhận được tải) rồi giải mã tên và nội dung bằng NK.

Quy tắc: thư hoặc ghi chú không thuộc người gọi trả `404`, không trả `403`, để không lộ sự tồn tại. Xóa ghi chú sẽ xóa luôn các thư và blob liên quan.

## 7. API

Dữ liệu dạng JSON, riêng blob là nhị phân thô. Lỗi có dạng `{ "error": "<mã>", "message": "<mô tả>" }`.

| Nhóm | Phương thức và đường dẫn | Đăng nhập | Thành công |
|---|---|---|---|
| Hệ thống | `GET /health` | Không | `200` |
| Tài khoản | `GET /api/auth/salt?username=` | Không | `200` salt và tham số KDF |
| Tài khoản | `POST /api/auth/register` | Không | `201` |
| Tài khoản | `POST /api/auth/login` | Không | `200` token JWT, `user_id`, `wrapped_uk`, `wrapped_private_key` |
| Tài khoản | `GET /api/users/{username}/public-key` | Có | `200` |
| Ghi chú | `POST /api/notes` (metadata) | Có | `201`, trạng thái chờ blob |
| Ghi chú | `PUT /api/notes/{id}/blob` (một lần, tối đa 51 MiB) | Có | `204` |
| Ghi chú | `GET /api/notes`, `GET /api/notes/{id}`, `GET /api/notes/{id}/blob` | Có | `200` |
| Ghi chú | `DELETE /api/notes/{id}` (kèm link, thư, blob) | Có | `204` |
| Chia sẻ | `POST /api/notes/{id}/shares` | Có | `201` `share_id`, `expires_at` |
| Chia sẻ | `GET /s/{share_id}` | Tùy link | `200` blob |
| Chia sẻ | `DELETE /api/shares/{share_id}` | Có | `204` |
| Đầu-cuối | `POST /api/e2e/send` | Có | `201` |
| Đầu-cuối | `GET /api/e2e/inbox` | Có | `200` |
| Đầu-cuối | `GET /api/e2e/inbox/{msg_id}/blob` | Có | `200` blob |

Quy ước chung:
- Mã lỗi dùng: `400` (sai dữ liệu), `401` (thiếu hoặc sai token), `404` (không tồn tại hoặc không thuộc người gọi), `409` (trùng ID hoặc tên), `410` (link hết hạn hoặc hết lượt), `413` (blob quá lớn), `415` (sai kiểu nội dung), `500`. Mã `403` không dùng: sai quyền sở hữu luôn trả `404`.
- Tạo ghi chú gồm hai bước vì metadata là JSON còn blob là nhị phân: gửi metadata trước (ghi chú ở trạng thái chờ, chưa hiện trong danh sách), rồi tải blob lên đúng một lần.
- JWT ký HS256, hiệu lực 1 giờ, gồm `sub` (là `user_id`), `iat`, `exp`, `jti`. Gửi bằng header `Authorization: Bearer`. `JWT_SECRET` và `SERVER_PEPPER` đọc từ biến môi trường, mỗi biến tối thiểu 32 byte, thiếu thì server không khởi động; không đưa vào mã nguồn hay Git.

## 8. Lược đồ CSDL (SQLite)

| Bảng | Các cột |
|---|---|
| `users` | `id`, `username` (duy nhất), `salt` và `kdf_m_kib`, `kdf_t`, `kdf_p` (tham số client), `auth_hash`, `server_salt` và `server_kdf_m_kib`, `server_kdf_t`, `server_kdf_p`, `public_key`, `wrapped_uk`, `wrapped_private_key`, `created_at` |
| `notes` | `id`, `owner_id` (khóa ngoại, xóa theo người dùng), `enc_name`, `wrapped_nk`, `size_bytes` (-1 là đang chờ blob), `blob_path`, `created_at` |
| `shares` | `id`, `note_id` (khóa ngoại, xóa theo ghi chú), `expires_at`, `max_views`, `used_views`, `require_auth`, `revoked`, `created_at` |
| `e2e_msgs` | `id`, `note_id`, `sender_id`, `recipient_id` (đều khóa ngoại, xóa theo), `eph_pk`, `wrapped_nk`, `created_at` |

- Blob lưu thành tệp trên đĩa, không nhét vào SQLite. Đường dẫn blob do server tự suy ra từ ID đã kiểm tra, không bao giờ dùng đường dẫn do client gửi.
- Bật khóa ngoại và chế độ WAL. Mọi truy vấn dùng tham số ràng buộc.

## 9. Công cụ và quy ước chung

| Hạng mục | Quyết định |
|---|---|
| Ngôn ngữ | C++17 |
| Xây dựng | CMake từ 3.21, vcpkg ở chế độ manifest với baseline cố định `27c5bb0a5135fc82649f2634cf0488342fd3b058` để mọi máy cài giống nhau |
| Mật mã | OpenSSL 3.5.10 (Argon2id cần OpenSSL từ 3.2, đã đáp ứng nên không dùng libsodium) |
| Thư viện chính | cpp-httplib 0.71.0, CLI11 2.7.2, SQLite3, jwt-cpp, nlohmann-json, GoogleTest. Phiên bản đầy đủ và trình biên dịch: `build.md` |
| Thư viện `crypto` | Công khai kiểu byte chuẩn, báo lỗi bằng một loại ngoại lệ thống nhất, khóa nhạy cảm tự xóa khi hủy đối tượng. Không để lộ kiểu của OpenSSL ra ngoài |
| Git | Nhánh `main` cộng nhánh theo công việc, merge qua pull request, mỗi PR có người review |
| Thư mục | `crypto`, `server`, `client` (mã nguồn), `test` (kiểm thử), `docs`. Khi nộp được gom thành `project_02_source`, `project_02_test`, `project_02_report` |

## 10. Các quyết định đã chốt

- Tên tệp được mã hóa (nằm trong `enc_name`, mục 3.2).
- Kích thước tệp tối đa 50 MiB do client kiểm tra; server nhận tối đa 51 MiB để đủ chỗ cho header và thẻ xác thực của các khối.
- Link chia sẻ có `require_auth` nhận **bất kỳ** tài khoản đăng nhập hợp lệ. Chia sẻ cho đúng một người dùng đã có luồng đầu-cuối (mục 6).
- Đổi mật khẩu: kiến trúc cho phép (chỉ bọc lại UK) nhưng chưa cài đặt.
- Ghi chú, blob và thư không có thời hạn tự xóa; chủ ghi chú tự xóa bằng `DELETE /api/notes/{id}`. Chỉ link chia sẻ hết hạn bị dọn tự động.

## 11. Giới hạn đã biết

- Người gửi trong chia sẻ đầu-cuối **không được xác thực bằng mật mã**: khóa gửi là khóa tạm, nên ai có khóa công khai của người nhận cũng tạo được gói hợp lệ, và server có thể sửa tên người gửi hiển thị. Muốn khắc phục cần chữ ký hoặc DH tĩnh.
- Kênh truyền là HTTP thường (chưa TLS): `auth_key` và token đi không mã hóa nếu server ở máy khác.
- Chưa có thu hồi token phía server: `logout` chỉ xóa phiên cục bộ, token cũ còn hiệu lực đến khi hết hạn.
- Có thể dò tên đăng nhập đã tồn tại qua `409` khi đăng ký và qua `404` khi tra khóa công khai. Chưa giới hạn tốc độ request.
- Mật khẩu chưa chuẩn hóa Unicode: cùng một mật khẩu có dấu gõ trên hai hệ điều hành có thể ra hai chuỗi byte khác nhau.
- Tên đăng nhập hiện cho phép bắt đầu bằng `-`, khi đó dùng CLI cần thêm `--` trước tên.
- Gửi trùng, gửi cho chính mình đều được phép; chưa có lệnh xóa thư khỏi hộp thư.
- Chưa mã hóa luồng: cả tệp (tối đa 50 MiB) được nạp vào bộ nhớ khi tải lên và tải xuống.
