# Đặc tả Chia sẻ qua URL Tạm thời (Temporary Share URL & Access Control)

Tài liệu này mô tả thiết kế định dạng URL chia sẻ tạm thời, cơ chế ký chống giả mạo token, siêu dữ liệu kiểm soát truy cập, quy trình xác thực phía server và cơ chế dọn dẹp liên kết hết hạn cho hệ thống **Note-Sharing Application** (công việc **H1–H4**, phụ trách: **Tạ Quang Mạnh – 24120089**).

---

## 1. Định dạng URL chia sẻ

```text
http(s)://<host>:<port>/s/<share_id>#k=<base64url(note_key)>
```

Ví dụ:
```text
http://127.0.0.1:8080/s/4f8c9a12b3d4e5f678901234567890ab_9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b#k=7fK9p...
```

### Nguyên tắc bảo mật Zero-Knowledge
1. **Khóa giải mã (`note_key`, 256-bit) đặt trong URL Fragment (`#k=...`)** mã hóa bằng `base64url` không padding (`RawURLEncoding`).
2. Theo chuẩn HTTP (RFC 9110 / RFC 3986), phần fragment (`#...`) **chỉ tồn tại ở phía client** và không bao giờ được gửi trong HTTP request line hoặc header lên server.
3. Do đó, server **không thể giải mã** nội dung ghi chú ngay cả khi người dùng tạo liên kết chia sẻ công khai.
4. Client khi mở URL sẽ tách `share_id` từ path `/s/<share_id>`, tách `note_key` từ fragment `#k=...`, gọi `GET /s/<share_id>` để lấy `ciphertext`, `nonce` và `note_id`, sau đó giải mã cục bộ bằng `AES-256-GCM(note_key, nonce, ciphertext, AAD = "noteshare:note:v1:" + note_id)`.

---

## 2. Cấu trúc `share_id` và chống giả mạo bằng HMAC-SHA256

`share_id` có độ dài 65 ký tự (thỏa mãn quy tắc định danh `^[a-zA-Z0-9_-]{1,128}$` của `internal/storage`), gồm 2 phần nối với nhau bằng dấu `_`:

```text
<share_id> = <random_token_hex>_<hmac_tag_hex>
```

- **`random_token_hex` (32 ký tự hex = 128-bit ngẫu nhiên):** sinh bằng `crypto/rand`, đảm bảo tính duy nhất và không thể đoán trước.
- **`hmac_tag_hex` (32 ký tự hex = 128-bit cắt từ HMAC-SHA256):**
  ```text
  hmac_tag = Truncate_16B(HMAC-SHA256(share_hmac_secret, "noteshare:share-token:v1:" + random_token_hex))
  ```
- Ngoài ra, bản ghi `Share` lưu thêm trường `token_hmac`, là HMAC-SHA256 trên **toàn bộ chính sách truy cập**: `share_id`, `note_id`, `owner_id`, `expires_at`, `max_views`, `require_auth`. Mỗi trường được ghi kèm độ dài để không thể ghép nhầm. Nhờ đó người sửa được `db.json` cũng không gia hạn link, nới số lượt xem hay bỏ yêu cầu đăng nhập được.
- `view_count` và `revoked` thay đổi trong lúc dùng nên không nằm trong HMAC: người ghi được vào `db.json` vẫn có thể đặt lại hai trường này.
- Mọi phép so sánh chữ ký HMAC đều dùng hàm thời gian hằng (`hmac.Equal`) nhằm tránh tấn công *timing side-channel*.

---

## 3. Siêu dữ liệu kiểm soát truy cập (`storage.Share`)

| Trường | Kiểu | Mô tả |
|---|---|---|
| `id` | `string` | `share_id` (token ngẫu nhiên 128-bit + HMAC tag) |
| `note_id` | `string` | ID của ghi chú được chia sẻ |
| `owner_id` | `string` | ID người tạo liên kết (chủ sở hữu ghi chú) |
| `expires_at` | `time.Time` | Thời điểm hết hạn theo UTC (bắt buộc ở tương lai) |
| `max_views` | `int` | Số lượt xem tối đa (`0` nghĩa là không giới hạn lượt xem) |
| `view_count` | `int` | Số lượt đã truy cập thành công |
| `require_auth` | `bool` | Nếu `true`, người mở link phải gửi JWT hợp lệ (`Authorization: Bearer ...`) |
| `revoked` | `bool` | Đánh dấu đã bị chủ sở hữu thu hồi |
| `token_hmac` | `string` | HMAC-SHA256 ràng buộc `share_id`, `note_id`, `owner_id`, `expires_at`, `max_views`, `require_auth` |
| `created_at` | `time.Time` | Thời điểm tạo liên kết (UTC) |

---

## 4. Đặc tả các HTTP Endpoint (`internal/share`)

### 4.1 `POST /api/notes/{id}/share` **[Auth]**
Tạo liên kết chia sẻ tạm thời cho ghi chú `{id}` (chỉ chủ sở hữu ghi chú mới có quyền).

**Request JSON:**
```json
{
  "expires_in": "10m",
  "max_views": 3,
  "require_auth": false
}
```
- `expires_in` (tùy chọn): chuỗi Go duration hợp lệ (ví dụ `"10m"`, `"24h"`). Có thể thay bằng `expires_at` (RFC 3339). Nếu bỏ trống cả hai, mặc định là `24h`.
- `max_views` (tùy chọn): số nguyên `>= 0` (`0` = không giới hạn).
- `require_auth` (tùy chọn): `true`/`false` (mặc định `false`).

**Response `201 Created`:**
```json
{
  "share_id": "4f8c9a12b3d4e5f678901234567890ab_9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b",
  "note_id": "...",
  "share_path": "/s/4f8c9a12b3d4e5f678901234567890ab_9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b",
  "expires_at": "2026-12-04T14:00:00Z",
  "max_views": 3,
  "view_count": 0,
  "require_auth": false,
  "revoked": false,
  "active": true,
  "created_at": "2026-12-04T13:50:00Z"
}
```
> **Lưu ý:** Client tự ghép `share_path` với base URL và fragment `#k=<base64url(note_key)>` để tạo URL hoàn chỉnh.

**Mã lỗi:** `400 BAD_REQUEST`, `401 UNAUTHORIZED`, `403 FORBIDDEN` (không phải chủ sở hữu), `404 NOT_FOUND` (ghi chú không tồn tại).

---

### 4.2 `GET /api/notes/{id}/shares` **[Auth]**
Liệt kê tất cả liên kết chia sẻ của ghi chú `{id}` (chỉ chủ sở hữu).

**Response `200 OK`:**
```json
{
  "shares": [
    {
      "share_id": "...",
      "note_id": "...",
      "share_path": "/s/...",
      "expires_at": "2026-12-04T14:00:00Z",
      "max_views": 3,
      "view_count": 1,
      "require_auth": false,
      "revoked": false,
      "active": true,
      "created_at": "2026-12-04T13:50:00Z"
    }
  ]
}
```

---

### 4.3 `DELETE /api/shares/{share_id}` **[Auth]**
Thu hồi liên kết chia sẻ `{share_id}` (chỉ chủ sở hữu mới có quyền thu hồi).

**Response `200 OK`:**
```json
{
  "revoked": true,
  "share_id": "..."
}
```

**Mã lỗi:** `401 UNAUTHORIZED`, `403 FORBIDDEN`, `404 NOT_FOUND`.

---

### 4.4 `GET /s/{share_id}` **[OptionalAuth]**
Xác thực liên kết chia sẻ và trả về dữ liệu mã hóa (`ciphertext`, `nonce`, `note_id`, `filename`, `mime_type`).

**Thứ tự kiểm tra:**
1. Kiểm tra định dạng & chữ ký HMAC của `share_id` → sai chữ ký trả `403 FORBIDDEN` (`INVALID_SHARE_TOKEN`).
2. Tra cứu `Share` trong `Store` → không còn bản ghi trả `410 GONE` (`SHARE_GONE`). Chữ ký hợp lệ chứng tỏ link từng tồn tại và đã bị dọn dẹp, nên mã trạng thái không đổi từ `410` thành `404` sau khi dọn.
3. Kiểm tra `token_hmac` trong `Store` → không khớp trả `403 FORBIDDEN` (`INVALID_SHARE_TOKEN`).
4. Nếu `share.RequireAuth == true` và request chưa có JWT hợp lệ → trả `401 UNAUTHORIZED` (`UNAUTHORIZED`) **trước khi tăng `view_count`**.
5. Kiểm tra trạng thái hoạt động (`revoked`, `expires_at <= now`, `max_views > 0 && view_count >= max_views`):
   - Nếu đã thu hồi, hết hạn hoặc hết lượt xem → trả `410 GONE` (`SHARE_EXPIRED` / `SHARE_REVOKED` / `SHARE_VIEW_LIMIT_REACHED`).
6. Tăng `view_count` nguyên tử qua `store.IncrementShareViews(shareID, now)` và tải `ciphertext` của ghi chú. Nếu một yêu cầu khác vừa dùng hết lượt hoặc vừa thu hồi link, server đọc lại bản ghi để trả đúng nguyên nhân.
7. Trả `200 OK`:
```json
{
  "share_id": "...",
  "note_id": "...",
  "filename": "report.pdf",
  "mime_type": "application/pdf",
  "size_bytes": 12345,
  "ciphertext": "<base64>",
  "nonce": "<base64>",
  "expires_at": "2026-12-04T14:00:00Z",
  "max_views": 3,
  "view_count": 1
}
```

---

## 5. Tự động dọn dẹp dữ liệu hết hạn

Module `internal/share` cung cấp goroutine dọn dẹp chạy định kỳ (`StartCleanup(ctx, store, interval)`):
- Theo chu kỳ cấu hình (mặc định `1m` trên production, có thể chỉnh ngắn hơn trong kiểm thử), goroutine gọi `store.PurgeExpiredShares(time.Now().UTC())` (và có thể dọn kèm `PurgeExpiredInbox`).
- Tất cả các liên kết đã hết hạn, đã bị thu hồi hoặc đã hết lượt xem (`!s.IsActive(now)`) bị xóa khỏi cơ sở dữ liệu.
- Goroutine dừng an toàn khi `context.Context` bị hủy lúc server shutdown.
