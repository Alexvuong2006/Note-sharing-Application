# Đặc tả API – Note-Sharing Application

Tài liệu này mô tả toàn bộ HTTP REST API giữa Client và Server để các thành viên trong nhóm thống nhất cài đặt.

- **Base URL mặc định:** `http://127.0.0.1:8080` (hoặc `https://...` khi cấu hình TLS)
- **Content-Type:** `application/json; charset=utf-8`
- **Giới hạn kích thước body mặc định:** `20 MiB` (trả về `413 Payload Too Large` nếu vượt quá)
- **Định dạng thời gian:** RFC 3339 UTC (ví dụ: `2026-12-03T15:00:00Z`)
- **Mã hóa dữ liệu nhị phân trong JSON:** Base64 chuẩn hoặc Base64URL (server chấp nhận cả hai khi nhận vào và trả về Base64 chuẩn hoặc Base64URL nhất quán theo từng trường).

---

## 1. Quy ước lỗi và xác thực

### 1.1 Định dạng phản hồi lỗi

Mọi phản hồi lỗi (`4xx`, `5xx`) có cấu trúc thống nhất:

```json
{
  "error": {
    "code": "INVALID_CREDENTIALS",
    "message": "Invalid username or password"
  }
}
```

### 1.2 Xác thực bằng JWT

Các endpoint có đánh dấu **[Auth]** yêu cầu header:

```http
Authorization: Bearer <jwt_token>
```

- **Thuật toán:** `HS256` (server kiểm tra nghiêm ngặt thuật toán ký, từ chối `none` hoặc thuật toán khác).
- **Claims:** `sub` (`user_id`), `usr` (`username`), `iat`, `exp`, `jti`.
- Token thiếu, sai định dạng, sai chữ ký, sai thuật toán hoặc đã hết hạn đều trả về `401 Unauthorized` với mã `UNAUTHORIZED`.

---

## 2. Kiểm tra trạng thái hệ thống

### `GET /api/health`

Kiểm tra server đang hoạt động.

**Response `200 OK`:**
```json
{
  "status": "ok",
  "time": "2026-12-03T15:00:00Z"
}
```

---

## 3. Xác thực người dùng (Auth – Khang)

### 3.1 `POST /api/register`

Đăng ký tài khoản mới. Server lưu mật khẩu dạng `Argon2id(password + pepper, salt_16B)` (PHC string), không bao giờ lưu mật khẩu rõ.

**Request:**
```json
{
  "username": "alice",
  "password": "StrongPassword123!",
  "kdf_salt": "MDEyMzQ1Njc4OWFiY2RlZg",
  "public_key": "<base64/base64url 32-byte X25519 public key>",
  "encrypted_private_key": "<tùy chọn: X25519 private key đã mã hóa bằng master_key ở client>"
}
```

- `username` (bắt buộc): 3–32 ký tự, chỉ gồm chữ cái, chữ số, `.`, `_`, `-`. Kiểm tra trùng không phân biệt hoa/thường.
- `password` (bắt buộc): 8–128 ký tự.
- `kdf_salt` (tùy chọn): 16–64 byte mã hóa base64/base64url (dùng ở client để dẫn xuất `master_key`). Nếu client không gửi, server tự sinh ngẫu nhiên 16 byte.
- `public_key` (tùy chọn lúc đăng ký, có thể cập nhật sau qua `PUT /api/me/keys`): nếu cung cấp phải giải mã ra đúng **32 byte** (khóa công khai X25519).
- `encrypted_private_key` (tùy chọn): tối đa 4096 byte (client tự mã hóa trước khi gửi).

**Response `201 Created`:**
```json
{
  "user_id": "a1b2c3d4-...",
  "username": "alice",
  "kdf_salt": "MDEyMzQ1Njc4OWFiY2RlZg",
  "public_key": "...",
  "created_at": "2026-12-03T15:00:00Z"
}
```

**Lỗi có thể gặp:**
- `400 BAD_REQUEST`: dữ liệu đầu vào không hợp lệ.
- `409 USERNAME_TAKEN`: tên đăng nhập đã tồn tại.

---

### 3.2 `POST /api/login`

Đăng nhập và nhận JWT. Có áp dụng **rate limiting** theo địa chỉ IP và theo `username` (mặc định tối đa 5 lần đăng nhập sai trong 1 phút).

**Request:**
```json
{
  "username": "alice",
  "password": "StrongPassword123!"
}
```

**Response `200 OK`:**
```json
{
  "token": "<jwt>",
  "token_type": "Bearer",
  "expires_at": "2026-12-03T16:00:00Z",
  "user": {
    "user_id": "a1b2c3d4-...",
    "username": "alice",
    "kdf_salt": "MDEyMzQ1Njc4OWFiY2RlZg",
    "public_key": "...",
    "encrypted_private_key": "..."
  }
}
```

**Lỗi có thể gặp:**
- `400 BAD_REQUEST`: thiếu trường bắt buộc.
- `401 INVALID_CREDENTIALS`: sai tên đăng nhập hoặc mật khẩu (so sánh constant-time, chống timing attack).
- `429 RATE_LIMITED`: đăng nhập sai quá số lần cho phép (kèm header `Retry-After`).

---

### 3.3 `GET /api/me` **[Auth]**

Lấy thông tin tài khoản hiện tại (bao gồm `kdf_salt`, `public_key`, `encrypted_private_key`).

**Response `200 OK`:**
```json
{
  "user_id": "a1b2c3d4-...",
  "username": "alice",
  "kdf_salt": "...",
  "public_key": "...",
  "encrypted_private_key": "...",
  "created_at": "2026-12-03T15:00:00Z"
}
```

### 3.4 `PUT /api/me/keys` **[Auth]**

Cập nhật khóa công khai X25519 và bản sao mã hóa của khóa riêng.

**Request:**
```json
{
  "public_key": "<base64/base64url 32-byte X25519 public key>",
  "encrypted_private_key": "<base64/base64url encrypted private key>"
}
```

**Response `200 OK`:** Trả về đối tượng user đã cập nhật (như `GET /api/me`).

---

## 4. Quản lý ghi chú đã mã hóa (Notes – Khang)

Server chỉ lưu trữ bản mã (`ciphertext`) và khóa đã bọc (`wrapped_key`), không thể giải mã nội dung ghi chú.

### 4.1 `POST /api/notes` **[Auth]**

Tải lên một ghi chú đã mã hóa phía client bằng AES-256-GCM.

**Request:**
```json
{
  "note_id": "tùy chọn (nếu client sinh trước để dùng làm AAD)",
  "filename": "report.pdf",
  "mime_type": "application/pdf",
  "ciphertext": "<base64 bản mã AES-256-GCM (kèm auth tag)>",
  "nonce": "<base64 12-byte nonce>",
  "wrapped_key": "<base64 note_key đã mã hóa bằng master_key>",
  "wrapped_key_nonce": "<base64 12-byte nonce bọc khóa>"
}
```

- `note_id` (tùy chọn): 16–64 ký tự `[a-zA-Z0-9_-]`. Nếu bỏ trống, server tự sinh UUIDv4.
- `filename` (bắt buộc): 1–255 ký tự.
- `ciphertext` (bắt buộc): base64 hợp lệ, không rỗng.
- `nonce` (bắt buộc): giải mã ra đúng 12 byte (GCM standard nonce).
- `wrapped_key` (bắt buộc): base64 hợp lệ, không rỗng.
- `wrapped_key_nonce` (bắt buộc): giải mã ra đúng 12 byte.

**Response `201 Created`:**
```json
{
  "note_id": "...",
  "filename": "report.pdf",
  "mime_type": "application/pdf",
  "size_bytes": 12345,
  "active_shares": 0,
  "created_at": "2026-12-03T15:05:00Z",
  "updated_at": "2026-12-03T15:05:00Z"
}
```

**Lỗi:** `400 BAD_REQUEST`, `401 UNAUTHORIZED`, `409 NOTE_EXISTS`, `413 PAYLOAD_TOO_LARGE`.

---

### 4.2 `GET /api/notes` **[Auth]**

Liệt kê tất cả ghi chú của người dùng đang đăng nhập (chỉ trả metadata, không kèm `ciphertext`).

**Response `200 OK`:**
```json
{
  "notes": [
    {
      "note_id": "...",
      "filename": "report.pdf",
      "mime_type": "application/pdf",
      "size_bytes": 12345,
      "active_shares": 1,
      "created_at": "2026-12-03T15:05:00Z",
      "updated_at": "2026-12-03T15:05:00Z"
    }
  ]
}
```

---

### 4.3 `GET /api/notes/{id}` **[Auth]**

Tải toàn bộ dữ liệu mã hóa của một ghi chú (chỉ chủ sở hữu được truy cập).

**Response `200 OK`:**
```json
{
  "note_id": "...",
  "filename": "report.pdf",
  "mime_type": "application/pdf",
  "size_bytes": 12345,
  "ciphertext": "<base64>",
  "nonce": "<base64>",
  "wrapped_key": "<base64>",
  "wrapped_key_nonce": "<base64>",
  "created_at": "2026-12-03T15:05:00Z",
  "updated_at": "2026-12-03T15:05:00Z"
}
```

**Lỗi:** `401 UNAUTHORIZED`, `403 FORBIDDEN` (không phải chủ sở hữu), `404 NOT_FOUND`.

---

### 4.4 `DELETE /api/notes/{id}` **[Auth]**

Xóa ghi chú, tệp bản mã trên đĩa và toàn bộ liên kết chia sẻ gắn với ghi chú đó (chỉ chủ sở hữu).

**Response `200 OK`:**
```json
{
  "deleted": true,
  "note_id": "..."
}
```

**Lỗi:** `401 UNAUTHORIZED`, `403 FORBIDDEN`, `404 NOT_FOUND`.

---

## 5. Hỗ trợ mã hóa đầu-cuối E2EE (Khang phối hợp Minh)

### 5.1 `GET /api/users/{username}/pubkey` **[Auth]**

Tra cứu khóa công khai X25519 của người nhận trước khi thực hiện trao đổi khóa Diffie-Hellman.

**Response `200 OK`:**
```json
{
  "user_id": "...",
  "username": "bob",
  "public_key": "<base64/base64url 32-byte X25519 public key>"
}
```

**Lỗi:** `401 UNAUTHORIZED`, `404 NOT_FOUND` (user không tồn tại hoặc chưa có public key).

---

### 5.2 `POST /api/inbox` **[Auth]**

Gửi ghi chú chia sẻ bằng mã hóa đầu-cuối (Diffie-Hellman ephemeral key + session key) đến hộp thư của người nhận.

**Request:**
```json
{
  "message_id": "<tùy chọn: 16-64 ký tự [a-zA-Z0-9_-], nếu client sinh trước để gắn vào HKDF info / AES-GCM AAD>",
  "recipient_username": "bob",
  "note_id": "<tùy chọn: 16-64 ký tự [a-zA-Z0-9_-], ID ghi chú gốc>",
  "filename": "secret.txt",
  "mime_type": "text/plain",
  "ephemeral_public_key": "<base64/base64url 32-byte X25519 ephemeral pubkey>",
  "encrypted_note_key": "<tùy chọn: base64 note_key đã mã hóa bằng session_key>",
  "key_nonce": "<tùy chọn: base64 12-byte nonce cho encrypted_note_key>",
  "ciphertext": "<base64 dữ liệu ghi chú đã mã hóa>",
  "nonce": "<base64 12-byte nonce cho ciphertext>",
  "expires_at": "2026-12-10T15:00:00Z"
}
```

- `message_id` (tùy chọn): 16–64 ký tự `[a-zA-Z0-9_-]`. Nếu bỏ trống, server tự sinh ID ngẫu nhiên 128-bit hex.
- `note_id` (tùy chọn): nếu cung cấp phải gồm 16–64 ký tự `[a-zA-Z0-9_-]`.
- `mime_type` (tùy chọn): tối đa 128 ký tự (mặc định `application/octet-stream`).

**Response `201 Created`:**
```json
{
  "message_id": "...",
  "sender_username": "alice",
  "recipient_username": "bob",
  "filename": "secret.txt",
  "mime_type": "text/plain",
  "size_bytes": 512,
  "expires_at": "2026-12-10T15:00:00Z",
  "created_at": "2026-12-03T15:10:00Z"
}
```

**Lỗi:** `400 BAD_REQUEST`, `401 UNAUTHORIZED`, `404 RECIPIENT_NOT_FOUND`, `409 MESSAGE_EXISTS`.

---

### 5.3 `GET /api/inbox` **[Auth]**

Liệt kê các ghi chú E2EE gửi tới người dùng hiện tại (tự động lọc bỏ mục đã hết hạn).

**Response `200 OK`:**
```json
{
  "items": [
    {
      "message_id": "...",
      "sender_username": "alice",
      "filename": "secret.txt",
      "mime_type": "text/plain",
      "size_bytes": 512,
      "expires_at": "2026-12-10T15:00:00Z",
      "created_at": "2026-12-03T15:10:00Z"
    }
  ]
}
```

---

### 5.4 `GET /api/inbox/{id}` **[Auth]**

Tải đầy đủ gói tin E2EE (chỉ người nhận mới được tải).

**Response `200 OK`:**
```json
{
  "message_id": "...",
  "sender_username": "alice",
  "recipient_username": "bob",
  "note_id": "...",
  "filename": "secret.txt",
  "mime_type": "text/plain",
  "size_bytes": 512,
  "ephemeral_public_key": "...",
  "encrypted_note_key": "...",
  "key_nonce": "...",
  "ciphertext": "...",
  "nonce": "...",
  "expires_at": "2026-12-10T15:00:00Z",
  "created_at": "2026-12-03T15:10:00Z"
}
```

**Lỗi:** `401 UNAUTHORIZED`, `403 FORBIDDEN`, `404 NOT_FOUND`, `410 GONE` (đã hết hạn).

---

### 5.5 `DELETE /api/inbox/{id}` **[Auth]**

Xóa gói tin E2EE (người nhận xóa sau khi nhận hoặc người gửi thu hồi).

**Response `200 OK`:**
```json
{
  "deleted": true,
  "message_id": "..."
}
```

---

## 6. Chia sẻ qua URL tạm thời (Mạnh phụ trách – H1–H4)

Bảng `shares` và các phương thức CRUD trong `internal/storage` đã được chuẩn bị sẵn để Mạnh gắn trực tiếp vào router qua interface `api.ShareRegistrar`:

```go
type ShareRegistrar interface {
    RegisterRoutes(mux *http.ServeMux, store storage.Store, requireAuth, optionalAuth func(http.Handler) http.Handler)
}
```

| Endpoint | Quyền | Mô tả |
|---|---|---|
| `POST /api/notes/{id}/share` | **[Auth]** | Tạo liên kết chia sẻ tạm thời (`expires_in` hoặc `expires_at`, `max_views`, `require_auth`) |
| `GET /api/notes/{id}/shares` | **[Auth]** | Liệt kê các liên kết chia sẻ của ghi chú |
| `DELETE /api/shares/{share_id}` | **[Auth]** | Thu hồi liên kết chia sẻ |
| `GET /s/{share_id}` | Tùy `require_auth` | Xác thực metadata và trả về `ciphertext` + `nonce` (trả `410 Gone` nếu hết hạn/hết lượt/đã thu hồi) |

> **Lưu ý bảo mật URL:** khóa giải mã (`note_key`) nằm trong URL fragment (`http://host:port/s/<share_id>#k=<base64url(note_key)>`) nên không bao giờ được gửi lên server.

---

## 7. Tích hợp Giao diện Web (CORS, Static Assets & Content-Negotiation)

### 7.1 CORS Middleware
- Bật thông qua biến môi trường `CORS_ALLOWED_ORIGINS` (danh sách origin cách nhau bằng dấu phẩy, ví dụ `https://alexvuong2006.github.io`, hoặc `*` cho môi trường dev).
- Luôn gắn `Vary: Origin`. Cho phép phương thức `GET, POST, PUT, DELETE, OPTIONS` với header `Authorization, Content-Type, Accept`, và expose `Retry-After` (hỗ trợ hiển thị thời gian chờ khi gặp `429`).
- Request preflight `OPTIONS` từ origin hợp lệ trả `204 No Content`; từ origin không nằm trong allowlist trả `403 Forbidden` với mã `CORS_ORIGIN_DENIED`.

### 7.2 Phục vụ tài nguyên Web tĩnh & Security Headers
- Khi `WEB_DIR` hợp lệ (mặc định tự tìm `./project_02_source/web` hoặc `./web`), server phục vụ `/`, `/index.html`, `/css/*`, `/js/*`, `/wasm/*`, `/favicon.ico`.
- Gắn tường minh `Content-Type: application/wasm` cho tệp `.wasm`, `Referrer-Policy: no-referrer` trên toàn bộ phản hồi (tránh rò rỉ `#k=` qua Referer), và `Content-Security-Policy` cho phép `'wasm-unsafe-eval'` + `worker-src 'self' blob:` (chạy Go WASM trong Web Worker).

### 7.3 Content-Negotiation trên `GET /s/{share_id}`
- **Trình duyệt mở trực tiếp trang** (`Accept` ưu tiên `text/html` và **không** truyền `?format=json`): server trả `index.html` đã rewrite `<base href="./">` → `<base href="/">` để tải đúng tài nguyên tĩnh, và **không trừ `view_count`**.
- **CLI / API / Web fetch JSON** (`Accept: application/json`, `*/*`, hoặc `?format=json`): server xác thực HMAC, `require_auth`, thời hạn, tăng `view_count` nguyên tử và trả JSON chứa `ciphertext` + `nonce` để client giải mã bằng `#k=`.


