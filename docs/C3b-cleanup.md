# C3b: Tự xóa dữ liệu hết hạn

Server có một luồng nền xóa các link chia sẻ đã hết hạn khỏi bảng `shares`. Luồng
này dọn một lần ngay khi server khởi động (kể cả link hết hạn lúc server đang tắt),
sau đó lặp lại theo chu kỳ.

## Quy tắc

Một link bị xóa khi `expires_at + CLEANUP_GRACE_SEC <= thời điểm hiện tại`.

| Trạng thái link | `GET /s/{share_id}` |
|---|---|
| Còn hiệu lực | `200` |
| Hết hạn hoặc hết lượt, chưa bị dọn | `410` |
| Đã hủy | `404` |
| Đã bị dọn | `404` |

- Việc chặn truy cập **không** phụ thuộc luồng dọn: link hết hạn bị từ chối ngay ở
  `GET /s/`. C3b chỉ xóa dữ liệu thừa.
- Thời gian giữ thêm là để người mở link nhận `410` (hết hạn) thay vì `404`.
- Link đã hủy hoặc hết lượt cũng bị xóa theo thời hạn của chính nó, vì mọi link đều
  có `expires_at` (tối đa 30 ngày).
- Sau khi link bị dọn, `DELETE /api/shares/{share_id}` cũng trả `404` (trước đó hủy lại vẫn trả `204`).
- Ghi chú, blob và thư E2E **không** bị xóa: chúng không có thời hạn và thuộc về
  chủ ghi chú, người có thể xóa bằng `DELETE /api/notes/{id}`.

## Cấu hình (biến môi trường của server)

| Biến | Mặc định | Khoảng hợp lệ | Ý nghĩa |
|---|---|---|---|
| `CLEANUP_INTERVAL_SEC` | `60` | 1 đến 86400 | Số giây giữa hai lần dọn |
| `CLEANUP_GRACE_SEC` | `86400` (24 giờ) | 0 đến 2592000 | Số giây giữ link sau khi hết hạn |

Giá trị sai thì server báo lỗi và không khởi động.

## Thử nhanh

Đặt `CLEANUP_INTERVAL_SEC=1` và `CLEANUP_GRACE_SEC=5`, khởi động server rồi tạo một
link hết hạn sau vài giây. Mở link ngay sau khi hết hạn nhận `410`; khoảng 5 giây sau,
server in `[cleanup] Da xoa 1 link het han.` và link trả `404`.
