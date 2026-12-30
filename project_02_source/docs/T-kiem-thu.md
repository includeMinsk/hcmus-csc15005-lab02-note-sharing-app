# T: Kiểm thử đầu-cuối

Bộ test này chạy **tệp thực thi `server` và `client` thật**, giống người dùng gõ lệnh:
mỗi test có server, cổng, CSDL và thư mục phiên riêng, xong thì tự xóa. Các test khác
trong `test/` gọi thẳng hàm C++ nên không kiểm tra được `main.cpp`, các lệnh CLI và
biến môi trường.

## Chạy

Build như `docs/build.md`, rồi:

```
ctest --preset windows-debug -L e2e        # chỉ test đầu-cuối
ctest --preset windows-debug               # toàn bộ
```

Thêm `-j 4` để chạy song song. Test không dùng cổng cố định và không đụng thư mục `data/`.

## Ánh xạ với yêu cầu của đề (mục 2.1)

| Nhóm | Test | Kiểm tra |
|---|---|---|
| **1. Xác thực** `E2E1_Auth` | `RegisterLoginLogoutAndErrors` | Đăng ký, đăng nhập, đăng xuất; mật khẩu ngắn, trùng tên; sai mật khẩu và tài khoản lạ báo lỗi giống hệt nhau |
| | `MissingForgedAndExpiredTokensAreRejected` | Token thiếu, sai chữ ký, hết hạn đều nhận `401` |
| | `ServerRefusesWeakSecrets` | Server không chạy khi pepper hoặc khóa JWT ngắn hơn 32 byte |
| | `AccountsAndNotesSurviveServerRestart` | Dữ liệu còn nguyên sau khi khởi động lại |
| **2. Mã hóa, giải mã, bảo vệ khóa** `E2E2_Encryption` | `EveryFileTypeRoundTripsByteForByte` | `.txt`, `.pdf`, `.docx`, tệp rỗng, đúng một khối, nhiều khối, tên có dấu |
| | `FiftyMebibyteLimit` | Đúng 50 MiB thì được, thêm 1 byte thì bị từ chối |
| | `ServerStorageHoldsNoSecrets` | CSDL, blob và log không chứa mật khẩu, nội dung, tên tệp, khóa ghi chú; mỗi ghi chú một khóa |
| | `TamperedTruncatedOrSwappedBlobsAreRejected` | Sửa 1 bit, đảo khối, cắt khối cuối, tráo blob: đều báo lỗi và không để lại tệp |
| | `OtherUsersCannotTouchANote` | Người khác không tải, chia sẻ, xóa được; xóa ghi chú thì xóa cả blob |
| **3. Giới hạn truy cập** `E2E3_AccessLimit` | `LinkOpensWithoutLoginUntilViewsRunOut` | Mở link không cần tài khoản; hết lượt nhận `410` |
| | `WrongKeyInLinkCannotDecrypt` | Link có khóa sai thì không giải mã được |
| | `ConcurrentRequestsNeverExceedMaxViews` | 20 request cùng lúc, giới hạn 3: đúng 3 thành công |
| | `ExpiredLinkIsBlockedThenRemoved` | Hết hạn nhận `410`, sau đó bị xóa khỏi CSDL (`C3b`) và nhận `404` |
| | `OnlyOwnerCanRevoke` | Chỉ chủ ghi chú hủy được link |
| | `RequireAuthLinkNeedsLogin` | Link `--require-auth` cần đăng nhập; lần bị chặn không mất lượt |
| **4. Mã hóa đầu-cuối** `E2E4_EndToEnd` | `OnlyRecipientCanReadAMessage` | Người thứ ba không đọc được, kể cả khi server chuyển thư cho họ |
| | `EverySendUsesAFreshSessionKey` | Mỗi lần gửi một khóa tạm mới; tráo khóa tạm thì không mở được |
| | `SwappedPublicKeyIsDetected` | Server tráo khóa công khai: client dừng và cảnh báo |
| | `DeletingNoteRemovesMessagesAndLinks` | Xóa ghi chú thì thư và link cũng mất |

Phần chi tiết của thuật toán (vector chuẩn NIST/RFC, từng byte của định dạng, xóa khóa khỏi
bộ nhớ) nằm ở unit test trong `test/crypto`.

## Giới hạn

- Không kiểm tra nhập mật khẩu bằng bàn phím và câu hỏi `y/N` khi xác nhận fingerprint:
  test dùng `LAB02_PASSWORD` và `--fingerprint`.
- Chỉ chạy trên một máy (`127.0.0.1`).

## Tệp

- `test/e2e/test_e2e_app.cpp`: các test.
- `test/e2e/process.*`: khởi chạy và dừng tiến trình trên Windows và Linux.
- `test/e2e/fixtures/`: tệp mẫu `.txt`, `.pdf`, `.docx`.
