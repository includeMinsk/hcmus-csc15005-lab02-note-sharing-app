# Phân công Lab02: Ứng dụng chia sẻ ghi chú (C++)

Nhóm 4 thành viên. Bắt đầu 18/12/2026, **hạn làm xong 30/12, nộp bài 31/12** (13 ngày, ngắn hơn 3 tuần ban đầu nên lịch đã được nén lại). Nhóm làm với sự hỗ trợ của AI Agent. Mỗi người viết test GoogleTest và phần báo cáo cho module của mình.

## 1. Phân công

### TV1: Nền tảng và xác thực (7 điểm)

| Mã | Công việc |
|---|---|
| A0 | Dựng CMake và vcpkg, chia thư mục `client`, `server`, `crypto`, `test`, bảo đảm cả 4 máy build được. Chốt phiên bản OpenSSL (Argon2id cần >= 3.2) hoặc chuyển sang libsodium. |
| A1 | Server cpp-httplib, lược đồ SQLite. |
| A2 | Đăng ký, đăng nhập, Argon2id (gọi qua thư viện `crypto`), jwt-cpp, middleware phân quyền. |

### TV2: Mật mã phía client (7 điểm, chưa kể review D1)

| Mã | Công việc |
|---|---|
| B1 | Thư viện `crypto` bọc OpenSSL: AES-256-GCM, Argon2id, HKDF, sinh số ngẫu nhiên, xóa khóa. |
| B2 | Dẫn xuất khóa từ mật khẩu, bọc khóa ghi chú và khóa riêng. |
| A3 | Khung lệnh CLI11, lệnh đăng ký, đăng nhập, lưu token (chuyển từ TV1). |
| Review D1 | Review phần X25519 + HKDF của TV4. |

### TV3: Ghi chú và URL tạm thời (7,5 điểm)

| Mã | Công việc |
|---|---|
| C1 | API và lệnh CLI cho tải lên, tải về, liệt kê, xóa. |
| B3 | Lệnh mã hóa rồi tải lên, tải về rồi giải mã (chuyển từ TV2, cùng luồng với C1). |
| C2 | Tạo và mở URL tạm thời, khóa nằm sau dấu `#`. |
| C3a | Thời hạn, số lượt truy cập, hủy chia sẻ, cờ --require-auth (bắt buộc kèm JWT hợp lệ khi mở link). |

### TV4: Mã hóa đầu-cuối và tích hợp (7,5 điểm)

| Mã | Công việc |
|---|---|
| D1 | X25519 và HKDF tạo khóa phiên, hủy khóa sau khi dùng. |
| D2 | API khóa công khai, lệnh gửi và nhận ghi chú giữa hai người dùng, kiểm tra fingerprint. |
| C3b | Tự xóa dữ liệu hết hạn (chuyển từ TV3). |
| T | Kiểm thử đầu-cuối, viết dần từ tuần 2. |
| R | Ghép báo cáo và đóng gói. Mỗi người tự viết phần của mình, TV4 chỉ ghép và thống nhất định dạng. |

## 2. Bảng phụ thuộc

"Cứng" nghĩa là không thể làm xong nếu thiếu việc đó. "Mềm" nghĩa là có thể bắt đầu bằng mock hoặc file header `.h`, rồi ghép sau.

| Việc | Người | Phụ thuộc cứng | Phụ thuộc mềm (có thể dùng mock/header) | Ghi chú |
|---|---|---|---|---|
| G0 | Cả nhóm | không | không | Chốt API, định dạng mã hóa, CSDL, cách dẫn xuất khóa. |
| A0 | TV1 | G0 | không | Khung CMake xong 19/12, hoàn chỉnh 20/12, cả nhóm chờ. |
| B1 | TV2 | G0, A0 (khung CMake) | không | Công bố `.h` ngày 19/12. Xong 21/12. |
| A1 | TV1 | A0 | không | |
| A2 | TV1 | A1, B1 (Argon2id) | B2 (định dạng khóa đăng nhập) | Dùng header của B1 để viết trước. |
| B2 | TV2 | B1 | không | |
| D1 | TV4 | B1 (X25519, HKDF) | không | Có thể viết trên header B1 từ ngày 1. |
| C1 (API) | TV3 | A1 | A2 (middleware) | Tạm dùng token giả khi A2 chưa xong. |
| A3 | TV2 | A0 | A2 (API đăng nhập), B2 | Dựng khung CLI trước, nối API sau. |
| C1 (CLI) | TV3 | C1 (API), A3 (khung CLI) | không | |
| B3 | TV3 | B2, C1, A3 | không | Cần A2 để có token thật. |
| C2 | TV3 | C1, B3 | không | Khóa trong `#` là khóa ghi chú từ B3. |
| C3a | TV3 | C2, A1 (cột metadata), A2 (kiểm tra JWT cho `--require-auth`) | A3 (đọc token đã lưu khi mở link) | Middleware A2 cần chế độ "tùy chọn" cho `/s/{share_id}`. |
| D2 | TV4 | D1, A2, A3, B2 (khóa riêng đã bọc) | C1 | API khóa công khai làm được từ tuần 1. |
| C3b | TV4 | C3a, A1 | không | |
| T | TV4 | Từng module xong thì test phần đó | không | Test đầu-cuối đầy đủ cần D2 và C3b. |
| R | TV4 | Phần báo cáo của cả 3 người | không | Hạn chót nội bộ: 30/12 (nộp 31/12). |

## 3. Sơ đồ phụ thuộc

```mermaid
graph TD
    G0[G0 Chốt API/định dạng/CSDL] --> A0
    G0 --> B1
    A0[A0 CMake + vcpkg] --> A1[A1 Server + SQLite]
    A0 --> B1[B1 Thư viện crypto]
    A0 --> A3[A3 Khung CLI]
    A1 --> A2[A2 Đăng ký/đăng nhập/JWT]
    B1 --> A2
    B1 --> B2[B2 Dẫn xuất và bọc khóa]
    B1 --> D1[D1 X25519 + HKDF]
    A1 --> C1[C1 API/CLI ghi chú]
    A2 -.mềm.-> C1
    C1 --> B3[B3 Mã hóa rồi upload / download rồi giải mã]
    B2 --> B3
    A3 --> B3
    B3 --> C2[C2 URL tạm thời]
    C1 --> C2
    C2 --> C3a[C3a Hạn dùng, lượt truy cập, hủy chia sẻ]
    C3a --> C3b[C3b Tự xóa dữ liệu hết hạn]
    D1 --> D2[D2 Gửi/nhận E2E + fingerprint]
    A2 --> D2
    A3 --> D2
    B2 --> D2
    D1 -.review.-> RV[Review D1 TV2]
    C3b --> T[T Test đầu-cuối]
    D2 --> T
    T --> R[R Ghép báo cáo + đóng gói]
    A2 --> C3a
    A3 -.mềm.-> C3a
```

## 4. Đường găng (critical path)

`G0 -> A0 -> B1 -> B2 -> B3 -> C2 -> C3a -> C3b -> T -> R`

Chậm một việc trên đường này là chậm cả nhóm. Vì vậy:

- A0 (khung CMake) xong 19/12, hoàn chỉnh 20/12. Header `crypto` của B1 công bố 19/12.
- B2 xong 23/12 để TV3 làm B3 từ 24/12.
- A3 xong 24/12, vì B3, C1 (CLI) và D2 đều chờ A3.
- C3a bắt đầu 27/12, đóng băng tính năng tối 29/12, chỉ còn đúng 1 ngày dự phòng.

## 5. Tiến độ theo ngày

### 5.1. Mốc chính

| Ngày | Mốc cần đạt |
|---|---|
| T6 18/12 | G0 chốt xong, repo có tài liệu và issue |
| CN 20/12 | A0: cả 4 máy build được. Header `crypto` đã công bố (19/12) |
| T4 23/12 | Đăng ký, đăng nhập chạy. B1, B2, D1 xong |
| T5 24/12 | A3 xong (CLI đăng nhập, lưu token) |
| CN 27/12 | Tải file, mã hóa, URL chia sẻ, gửi và nhận đầu-cuối chạy được |
| T3 29/12 | C3a, C3b, T xong. **Đóng băng tính năng buổi tối**, chỉ sửa lỗi sau đó |
| T4 30/12 | Build lại từ bản clone sạch, ghép báo cáo, đóng gói ZIP |
| T5 31/12 | Nộp bài (buổi sáng, không để sát giờ) |

### 5.2. Lịch từng việc

| Việc | Người | Bắt đầu | Xong | Cần xong trước |
|---|---|---|---|---|
| G0 | Cả nhóm | 18/12 | 18/12 | không |
| A0 | TV1 | 18/12 | 20/12 | G0 |
| B1 (header) | TV2 | 19/12 | 19/12 | G0 |
| B1 (đầy đủ) | TV2 | 19/12 | 21/12 | A0 (khung CMake, 19/12) |
| A1 | TV1 | 20/12 | 21/12 | A0 |
| D1 | TV4 | 20/12 | 22/12 | B1 (header, X25519 và HKDF) |
| C1 (API) | TV3 | 21/12 | 23/12 | A1 (21/12) |
| A2 | TV1 | 21/12 | 23/12 | A1, B1 (Argon2id) |
| B2 | TV2 | 21/12 | 23/12 | B1 (21/12) |
| Review D1 | TV2 | 23/12 | 23/12 | D1 |
| A3 | TV2 | 21/12 (khung), 23/12 | 24/12 | A0; A2 và B2 để nối API |
| C1 (CLI) | TV3 | 24/12 | 25/12 | C1 (API), A3 |
| D2 (API khóa công khai) | TV4 | 21/12 | 22/12 | A1 |
| D2 (gửi, nhận, fingerprint) | TV4 | 24/12 | 27/12 | D1, A2, A3, B2 |
| B3 | TV3 | 24/12 | 26/12 | B2, C1, A3 |
| C2 | TV3 | 26/12 | 27/12 | B3 |
| C3a (gồm `--require-auth`) | TV3 | 27/12 | 28/12 | C2, A2 |
| C3b | TV4 | 28/12 | 29/12 | C3a, A1 |
| T (đầu-cuối) | TV4 | viết dần từ 22/12 | 29/12 | từng module; đầy đủ cần D2, C3b |
| Báo cáo từng phần | Mỗi người | ngay khi xong module | 28/12 | module của mình |
| R (ghép, đóng gói) | TV4 | 29/12 | 30/12 | các phần báo cáo |

### 5.3. Chỗ dễ trễ

1. **TV3 dồn ở cuối.** Chuỗi B3, C2, C3a nằm trên đường găng và chỉ còn 1 ngày dự phòng. A3 hoặc B2 trễ một ngày là cả chuỗi trễ theo.
2. **TV4 nặng ngày 29/12:** C3b, test đầu-cuối và bắt đầu ghép báo cáo cùng lúc. Báo cáo từng phần phải nộp cho TV4 đúng hạn 28/12.
3. **TV1 rảnh từ 24/12.** Nên nhận thêm việc: viết test xác thực và giới hạn truy cập (gồm ca `--require-auth` không có token và token hết hạn), hoặc làm sớm chế độ middleware "tùy chọn" cho `/s/`.

### 5.4. Khi làm cùng AI Agent

- Mỗi người đọc kỹ phần agent sinh ra và chạy test trước khi merge, nhất là `crypto`, D1 và luồng khóa. Đề yêu cầu sinh viên nắm cách dùng thư viện. Review chéo (B1, D1) vẫn giữ.
- Đầu mỗi phiên, cho agent đọc `G0-thiet-ke.md` và header `crypto` để các module không lệch giao diện.
- Bảo agent viết test GoogleTest cùng lúc với code. Chương trình không biên dịch được thì phần đó không có điểm.
- Ghi tên và phiên bản thư viện, trình biên dịch vào một bảng chung ngay khi thêm, báo cáo bắt buộc có.
- Báo cáo không được chèn mã nguồn. Nhờ agent vẽ sơ đồ thiết kế và luồng từ `G0-thiet-ke.md`.

## 6. Điểm cần chốt ở G0

1. **Tách khóa đăng nhập và khóa mã hóa.** Hai khóa dẫn xuất riêng từ mật khẩu (ví dụ HKDF với hai nhãn khác nhau). Nếu dùng chung, server suy ra được khóa giải mã ghi chú.
2. **Mã hóa tệp lớn.** Ghi chú có thể là `.pdf` hoặc `.docx`, nên chốt mã hóa theo khối (chunk) cho AES-GCM, mỗi khối có nonce riêng.
3. **Argon2id.** OpenSSL chỉ hỗ trợ từ 3.2, kiểm tra vcpkg trên cả 4 máy, nếu không thì dùng libsodium (thuộc A0).
4. **Giao diện `crypto`.** TV2 công bố file `.h` trước để TV1, TV3, TV4 viết code theo.
5. **Lược đồ CSDL.** Chốt sớm các cột metadata chia sẻ (hạn dùng, số lượt truy cập) để C3a không phải sửa schema của A1.
