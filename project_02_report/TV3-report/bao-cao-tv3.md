# Phần báo cáo của TV3: Ghi chú, mã hóa tệp phía client và URL chia sẻ tạm thời

## Chương 2. Thiết kế và kiến trúc

### 2.5 (phần TV3). Lưu trữ và API quản lý ghi chú

Metadata của ghi chú được lưu trong bảng `notes` (tên tệp đã mã hóa, `NK` đã bọc, kích thước, đường dẫn blob, thời điểm tạo). Nội dung đã mã hóa được lưu thành tệp trên đĩa, có tên là `note_id` đổi sang 32 ký tự hex thường. Thông tin chia sẻ nằm trong bảng `shares` (thời điểm hết hạn, lượt tối đa, lượt đã dùng, yêu cầu đăng nhập, trạng thái hủy).

| Phương thức | Endpoint | Chức năng |
|---|---|---|
| POST | `/api/notes` | Tạo bản ghi ghi chú |
| PUT | `/api/notes/{id}/blob` | Tải lên nội dung đã mã hóa |
| GET | `/api/notes` | Liệt kê ghi chú |
| GET | `/api/notes/{id}` | Lấy metadata |
| GET | `/api/notes/{id}/blob` | Tải nội dung đã mã hóa |
| DELETE | `/api/notes/{id}` | Xóa ghi chú |
| POST | `/api/notes/{id}/shares` | Tạo liên kết chia sẻ |
| DELETE | `/api/shares/{share_id}` | Hủy liên kết chia sẻ |
| GET | `/s/{share_id}` | Mở liên kết chia sẻ |

Các endpoint dưới `/api` ở trên yêu cầu JWT. `/s/{share_id}` chỉ yêu cầu đăng nhập khi liên kết được tạo với `require_auth`.

Các quy tắc bảo mật:

- Chủ sở hữu được xác định từ JWT, client không tự khai báo.
- Truy cập ghi chú của người khác trả về `404` thay vì `403`, để không tiết lộ ghi chú có tồn tại hay không.
- Blob không được rỗng, tối đa 51 MiB và chỉ được tải lên một lần.
- Metadata được kiểm tra trước khi lưu: `note_id` đúng định dạng, tên đã mã hóa tối đa 4096 ký tự, `NK` đã bọc đúng 60 byte.
- Chỉ ghi chú đã có blob mới được liệt kê (mới nhất trước), xem, tải hoặc chia sẻ.
- Trước khi trả blob, server đối chiếu kích thước tệp trên đĩa với kích thước đã lưu.
- Đường dẫn blob do server tạo từ `note_id` đã kiểm tra, không dùng đường dẫn của client.
- Xóa ghi chú sẽ xóa các bản ghi liên quan (khóa ngoại `ON DELETE CASCADE`) và tệp blob.

Các mã lỗi chính của API ghi chú:

| Mã | Trường hợp |
|---|---|
| `400` | Dữ liệu hoặc ID sai định dạng, blob rỗng |
| `401` | Thiếu hoặc sai JWT |
| `404` | Không tìm thấy, không thuộc sở hữu, hoặc blob thiếu hay sai kích thước |
| `409` | Trùng `note_id` hoặc blob đã được tải lên |
| `413` | Blob vượt giới hạn |
| `415` | Sai `Content-Type` |
| `500` | Lỗi cơ sở dữ liệu hoặc đọc, ghi tệp |

### 2.6. Quản lý ghi chú và URL chia sẻ tạm thời

#### 2.6.1. Mã hóa và tải lên

1. Người dùng nhập mật khẩu để mở `UK`.
2. Client kiểm tra tệp: là tệp thường, không quá 50 MiB, tên hợp lệ.
3. Client sinh `note_id` và `NK` ngẫu nhiên.
4. Nội dung được mã hóa bằng `NK` theo khối 64 KiB.
5. Tên tệp được mã hóa bằng `NK`, với AAD gồm nhãn `NoteShare/name/v1`, một byte 0 và `note_id`. `NK` được bọc bằng `UK`.
6. Client gửi metadata qua `POST /api/notes`, rồi gửi bản mã qua `PUT /api/notes/{id}/blob`.

Vì AAD của tên tệp gắn với `note_id`, tên đã mã hóa không thể bị chuyển sang ghi chú khác mà không bị phát hiện.

#### 2.6.2. Tải xuống và giải mã

Client lấy metadata, kiểm tra server trả đúng ghi chú, mở `NK` và kiểm tra tệp đích. Chỉ khi tệp đích hợp lệ, client mới tải blob. Dữ liệu được giải mã ra tệp tạm và chỉ trở thành tệp đích sau khi mọi khối đã được xác thực.

**Hình 6. Sơ đồ tuần tự: Upload và Download ghi chú**

```mermaid
sequenceDiagram
    actor U as Người dùng
    participant C as Client CLI
    participant S as Server
    participant D as SQLite và blob

    Note over U,D: Upload
    U->>C: Lệnh upload và mật khẩu
    C->>C: Mở UK, kiểm tra tệp, sinh note_id và NK
    C->>C: Mã hóa nội dung và tên tệp, bọc NK
    C->>S: POST /api/notes (metadata, JWT)
    S->>D: Lưu bản ghi chờ blob
    S-->>C: Thành công
    C->>S: PUT /api/notes/{id}/blob
    S->>D: Ghi blob, cập nhật kích thước
    S-->>C: Kết quả
    opt PUT bị server từ chối bằng mã lỗi HTTP
        C->>S: DELETE /api/notes/{id}
    end

    Note over U,D: Download
    U->>C: Lệnh download và mật khẩu
    C->>S: GET /api/notes/{id} (JWT)
    S-->>C: Metadata
    C->>C: Mở NK, kiểm tra tệp đích
    C->>S: GET /api/notes/{id}/blob (JWT)
    S-->>C: Blob đã mã hóa
    C->>C: Giải mã ra tệp tạm
    C->>C: Xác thực đủ mọi khối rồi lưu tệp đích
    C-->>U: Tệp gốc
```

#### 2.6.3. Lệnh CLI

| Lệnh và tùy chọn | Chức năng |
|---|---|
| `list [--ids-only]` | Liệt kê ghi chú; `--ids-only` không hỏi mật khẩu và không giải mã tên |
| `upload <tệp>` | Mã hóa và tải lên |
| `download <id> [-o tệp] [--force]` | Tải xuống và giải mã |
| `delete <id>` | Xóa ghi chú |
| `share <id> [--expires giây] [--max-views n] [--require-auth]` | Tạo liên kết chia sẻ |
| `open <url> [-o tệp] [--force]` | Mở liên kết và giải mã |
| `revoke <share_id>` | Hủy liên kết |

`--expires` mặc định 3600 giây, trong khoảng 1 giây đến 30 ngày. `--max-views` mặc định 0 (không giới hạn), tối đa 1.000.000.

#### 2.6.4. URL chia sẻ tạm thời

Liên kết có dạng `http://host:port/s/{share_id}#{nk_base64url}`. Server sinh `share_id`, client ghép `NK` vào sau dấu `#`. Phần này (fragment) **không được gửi lên server**.

Khi mở liên kết, client chỉ chấp nhận URL bắt đầu bằng `http://`, có đúng một dấu `#`, địa chỉ server không chứa đường dẫn, truy vấn hay thông tin đăng nhập, `share_id` hợp lệ và khóa dài đúng 32 byte. Server trả blob kèm header `X-Note-Id` và `X-Enc-Name`.

Người nhận không cần nhập mật khẩu. Ai có đầy đủ URL đều giải mã được nội dung nhận về, nên URL cần được gửi qua kênh tin cậy. Hệ thống dùng HTTP chưa có TLS, nên chỉ an toàn trên localhost.

Server xử lý `GET /s/{share_id}` theo thứ tự: kiểm tra liên kết, kiểm tra JWT nếu liên kết yêu cầu, đọc đầy đủ blob, rồi mới trừ lượt. Phản hồi thành công có `Cache-Control: no-store`. Yêu cầu `HEAD` không làm mất lượt.

| Mã lỗi | Ý nghĩa khi mở liên kết |
|---|---|
| `401` | Liên kết yêu cầu đăng nhập nhưng JWT thiếu hoặc không hợp lệ |
| `404` | Liên kết không tồn tại, đã hủy, hoặc blob thiếu hay sai kích thước |
| `410` | Liên kết đã hết hạn hoặc hết lượt xem |
| `500` | Lỗi cơ sở dữ liệu hoặc đọc blob không đầy đủ |

#### 2.6.5. Yêu cầu đăng nhập và hủy liên kết

Với `--require-auth`, người mở phải đăng nhập. Tùy chọn này chấp nhận bất kỳ tài khoản hợp lệ nào trên server, không giới hạn theo danh sách người nhận. Client chỉ gửi JWT khi địa chỉ server trong liên kết trùng với server đã đăng nhập, để một liên kết giả không lấy được token.

Chủ ghi chú hủy liên kết bằng `revoke`. Người dùng khác không hủy được, và liên kết đã hủy không mở được nữa.

**Hình 7. Sơ đồ tuần tự: Tạo, mở và hủy URL chia sẻ**

```mermaid
sequenceDiagram
    actor A as Chủ sở hữu
    participant CA as Client của chủ sở hữu
    participant S as Server
    participant CB as Client người nhận
    actor B as Người nhận

    A->>CA: Lệnh share và mật khẩu
    CA->>S: GET /api/notes/{id} (JWT)
    S-->>CA: Metadata có NK đã bọc
    CA->>CA: Mở UK rồi mở NK
    CA->>S: POST /api/notes/{id}/shares (expires_in, max_views, require_auth)
    S-->>CA: share_id
    CA-->>A: URL có NK ở fragment
    A-->>B: Gửi URL qua kênh ngoài hệ thống

    B->>CB: Lệnh open kèm URL
    CB->>CB: Tách NK, kiểm tra tệp đích
    CB->>S: GET /s/{share_id} (JWT nếu cùng server, không kèm NK)
    S->>S: Kiểm tra liên kết và JWT nếu được yêu cầu
    S->>S: Đọc đầy đủ blob, sau đó tăng used_views
    alt Hợp lệ
        S-->>CB: Blob, X-Note-Id, X-Enc-Name
        CB->>CB: Giải mã bằng NK qua tệp tạm
        CB-->>B: Tệp gốc
    else Không hợp lệ
        S-->>CB: Mã lỗi
    end

    opt Hủy liên kết
        A->>CA: Lệnh revoke
        CA->>S: DELETE /api/shares/{share_id} (JWT)
        S-->>CA: Thành công
    end
```

### 2.2 (phần TV3). Lưu ý sử dụng thư viện

| Thư viện | Vai trò | Cách dùng an toàn |
|---|---|---|
| OpenSSL 3.5.10 (qua module `crypto`) | AES-256-GCM, sinh số ngẫu nhiên | Mã hóa có xác thực, chỉ lưu tệp khi Tag hợp lệ |
| cpp-httplib 0.71.0 | HTTP server và client | Giới hạn kích thước payload |
| SQLite3 3.55.0 | Metadata và chia sẻ | Khóa ngoại, WAL, truy cập qua mutex |
| CLI11 2.7.2 | Phân tích lệnh | Kiểm tra khoảng giá trị, không nhận mật khẩu qua tham số |
| nlohmann-json 3.12.0 | Trao đổi metadata | Kiểm tra trường và kiểu dữ liệu server trả về |

## Chương 3. Chi tiết cài đặt và tối ưu

### 3.x. Tạo ghi chú 2 pha

- **Vấn đề:** metadata JSON và nội dung nhị phân lớn cần xử lý khác nhau, và tải blob có thể thất bại.
- **Cách làm:** tạo bản ghi chờ trước, tải blob sau. Client chỉ xóa bản ghi chờ khi server trả mã lỗi rõ ràng. Nếu lỗi mạng thì không xóa, vì server có thể đã lưu blob.
- **Phía server:** blob được ghi ra tệp tạm `.upload.tmp`, đổi tên thành tệp chính, rồi mới cập nhật kích thước trong cơ sở dữ liệu. Nếu cập nhật thất bại, server xóa tệp.
- **Kết quả:** tránh mã hóa Base64 nội dung (tăng khoảng 33%) và tránh xóa nhầm dữ liệu đã lưu thành công.

### 3.x. Mã hóa theo khối và giới hạn kích thước

- **Cách làm:** nội dung được mã hóa và xác thực theo khối 64 KiB. Trần blob phía server là 51 MiB.
- **Số liệu tính toán:** tệp 50 MiB gồm 800 khối, tăng thêm 17 byte header và 800 × 16 byte Tag, tổng 12.817 byte (khoảng 0,024%).
- **Giới hạn hiện tại:** client vẫn giữ toàn bộ bản mã trong bộ nhớ khi tải lên và tải xuống, nên bộ nhớ sử dụng tăng theo kích thước tệp.

### 3.x. Bảo vệ lượt xem

- **Phía server:** đọc đầy đủ blob trước, rồi cập nhật `used_views` bằng một lệnh `UPDATE` có điều kiện (chưa hủy, chưa hết hạn, còn lượt). Nếu không dòng nào được cập nhật, server đọc lại trạng thái để trả đúng `404` hoặc `410`. Nhờ đó các yêu cầu đồng thời không vượt `max_views`, và blob thiếu hay yêu cầu chưa đăng nhập không làm mất lượt.
- **Thời gian giữ khóa:** blob được đọc ngoài vùng khóa cơ sở dữ liệu khi mở liên kết, nên việc đọc tệp lớn không chặn các truy vấn khác.
- **Phía client:** trước khi gọi `GET /s/{share_id}`, client kiểm tra tệp đích đã tồn tại chưa, thư mục đích có tồn tại và ghi được không. Lỗi đường dẫn thông thường vì vậy không làm mất lượt.
- **Giới hạn:** server không có `NK`, nên một khi blob đã được trả về thì lượt được tính, kể cả khi client giải mã hoặc ghi đĩa thất bại.

### 3.x. Lưu tệp an toàn

- **Giải mã qua tệp tạm:** tệp tạm có hậu tố ngẫu nhiên `.part` và bị xóa nếu có lỗi.
- **Không ghi đè ngoài ý muốn:** khi không có `--force`, client tạo hard link từ tệp tạm sang tệp đích. Thao tác này thất bại nếu đích đã tồn tại, kể cả khi tệp vừa xuất hiện sau bước kiểm tra.
- **Ghi đè có khôi phục:** khi có `--force`, tệp cũ được đổi thành bản sao lưu và được khôi phục nếu bước thay thế thất bại.
- **Tên tệp:** client từ chối tên rỗng, dài quá 255 byte, `.`, `..`, ký tự điều khiển và các ký tự `/ \ : * ? " < > |`.
- **Trùng tên khi mở liên kết:** nếu không có `-o` và `--force`, client tự thêm ` (1)`, ` (2)` vào tên để không mất lượt xem.

## Chương 4. Thách thức và giải pháp

| Thách thức | Giải pháp |
|---|---|
| Tải lên gồm hai bước có thể để lại bản ghi dở dang | Xóa bản ghi chờ khi server từ chối; giữ lại khi không biết kết quả |
| Nhiều yêu cầu đồng thời vượt `max_views` | Đọc blob trước, sau đó `UPDATE` có điều kiện |
| Mất lượt xem vì lỗi tệp đích | Kiểm tra đường dẫn và quyền ghi trước khi gọi server |
| Liên kết giả lấy JWT của người mở | Chỉ gửi token khi đúng server đã đăng nhập |
| Chia sẻ mà server không biết `NK` | Đặt `NK` sau dấu `#` và tách tại client |
| Tên tệp do người khác đặt có thể nguy hiểm | Chỉ chấp nhận tên tệp đơn, không chứa đường dẫn |

## Chương 5. Kiểm thử

Kiểm thử dùng GoogleTest 1.18.0, chạy qua CTest.

| Tệp kiểm thử | Số case | Nội dung |
|---|---|---|
| `test/server/test_C1_API.cpp` | 6 | CRUD theo chủ sở hữu; yêu cầu lỗi, trùng, chưa đăng nhập; giới hạn blob và tải một lần; hết lượt, hết hạn, đã hủy; blob thiếu không trừ lượt; tạo chia sẻ sai `Content-Type` |
| `test/client/test_B3_flow.cpp` | 5 | Round-trip và server không thấy bản rõ; sai khóa, sửa dữ liệu, ghi đè; không ghi đè thư mục; `--require-auth` và `revoke`; từ chối tên tệp chứa đường dẫn |
| `test/client/test_C1_CLI.cpp` | 7 | Xóa bản ghi chờ; chặn ID sai; URL hỏng; tạo và mở liên kết; từ chối thư mục; hai trường hợp mở không có `-o` |

Tổng cộng **18 test case**. Ánh xạ yêu cầu: mã hóa và giải mã (`test_B3_flow`), giới hạn truy cập (chia sẻ, hết lượt, đăng nhập, hủy) và quản lý ghi chú (`test_C1_API`, `test_C1_CLI`).

## Chương 6. Cải tiến tương lai và giới hạn (gửi TV4)

- Mã hóa, giải mã và truyền tệp theo luồng từ đầu đến cuối để không giữ toàn bộ bản mã trong bộ nhớ.
- Giới hạn `--require-auth` theo danh sách người nhận cụ thể.
- Bổ sung TLS cho đường truyền.
- Đưa việc ghi blob khi tải lên ra ngoài vùng khóa cơ sở dữ liệu, để tệp lớn không chặn các yêu cầu khác.
- Phân trang cho `list` và hỗ trợ tải lên tiếp tục.