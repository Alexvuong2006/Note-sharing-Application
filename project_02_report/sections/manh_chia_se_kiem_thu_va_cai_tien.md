# PHẦN BÁO CÁO – CHIA SẺ URL TẠM THỜI, KIỂM THỬ & CẢI TIẾN TƯƠNG LAI

> **Tài liệu nguồn để tổng hợp báo cáo PDF (H8)**
> **Môn học:** Nhập môn mã hóa mật mã – Bộ môn Công nghệ Tri thức
> **Nhóm 10:** 24120070 – Vương Hữu Khang · 24120089 – Tạ Quang Mạnh · 24120091 – Lâm Duy Minh
> **Phụ trách phần này:** 24120089 – Tạ Quang Mạnh

---

## 1. Chi tiết cài đặt: Chia sẻ qua URL tạm thời & Kiểm soát truy cập

### 1.1 Thiết kế URL Zero-Knowledge (`#k=...`)
- Liên kết chia sẻ có dạng: `http(s)://<host>:<port>/s/<share_id>#k=<base64url(note_key)>`.
- Khóa giải mã ghi chú (`note_key`, 256-bit) được mã hóa bằng `base64url` không padding và đặt trong phần **URL fragment (`#k=...`)**. Theo đặc tả HTTP, phần fragment chỉ được xử lý ở phía client và **không bao giờ được gửi lên server**, đảm bảo server vẫn duy trì tính chất *zero-knowledge* ngay cả khi người dùng tạo liên kết chia sẻ công khai.

### 1.2 Bảo vệ token chia sẻ bằng HMAC-SHA256
- Mỗi `share_id` (65 ký tự) gồm hai phần: token ngẫu nhiên 128-bit sinh từ `crypto/rand` nối với thẻ xác thực **HMAC-SHA256** cắt gọn 128-bit (`<random_hex>_<hmac_hex>`).
- Ngoài ra, bản ghi `Share` trong tầng lưu trữ (`internal/storage`) lưu thêm trường `token_hmac`, là HMAC-SHA256 trên `share_id`, `note_id`, `owner_id`, `expires_at`, `max_views` và `require_auth` (mỗi trường kèm độ dài). Người sửa được cơ sở dữ liệu cũng không thể gia hạn link, nới số lượt xem hay bỏ yêu cầu đăng nhập.
- Mọi phép kiểm tra chữ ký HMAC đều thực hiện so sánh thời gian hằng (*constant-time*) bằng `hmac.Equal` nhằm chống tấn công dò chữ ký qua kênh thời gian.

### 1.3 Kiểm soát truy cập & tự động dọn dẹp
```mermaid
flowchart TD
    REQ["GET /s/{share_id}"] --> SIG{"1. Kiểm tra chữ ký HMAC\ncủa share_id"}
    SIG -- "Sai / giả mạo" --> E403["403 Forbidden\nINVALID_SHARE_TOKEN"]
    SIG -- "Hợp lệ" --> DB{"2. Tra cứu trong Store\nvà kiểm tra token_hmac"}
    DB -- "Không tồn tại" --> E404["410 Gone\nSHARE_GONE (đã dọn dẹp)"]
    DB -- "Tồn tại" --> AUTH{"3. require_auth = true\nvà thiếu JWT?"}
    AUTH -- "Có" --> E401["401 Unauthorized\n(không trừ lượt xem)"]
    AUTH -- "Không" --> STATE{"4. Còn hiệu lực?\nchưa thu hồi, chưa hết hạn,\nchưa đạt max_views"}
    STATE -- "Hết hạn / thu hồi / hết lượt" --> E410["410 Gone"]
    STATE -- "Hợp lệ" --> INC["5. Tăng view_count nguyên tử\nvà trả ciphertext + nonce"]
```

- **Thu hồi chủ động:** Chủ sở hữu có thể thu hồi ngay lập tức qua `DELETE /api/shares/{share_id}` (hoặc lệnh CLI `client revoke <share_id>`).
- **Dọn dẹp tự động:** Một goroutine nền (`StartCleanup`) chạy định kỳ trên server để gọi `PurgeExpiredShares` và `PurgeExpiredInbox`, xóa bỏ các liên kết đã hết hạn, đã bị thu hồi hoặc đã hết lượt xem khỏi cơ sở dữ liệu.
- **Lệnh Client CLI:** Bổ sung đầy đủ các lệnh `share` (hỗ trợ `--expire`, `--max-views`, `--require-auth`), `open` (tải bản mã và giải mã cục bộ bằng khóa trong `#k=...`), `revoke`, cùng tùy chọn `list --shares` để theo dõi trạng thái chia sẻ.

---

## 2. Thách thức và giải pháp (phần Chia sẻ URL & Kiểm thử)

1. **Ngăn chặn tiêu tốn lượt xem khi yêu cầu đăng nhập (`require_auth`):**
   - *Thách thức:* Nếu kiểm tra và tăng `view_count` trước khi kiểm tra JWT ở endpoint `GET /s/{share_id}`, kẻ tấn công chưa đăng nhập có thể gửi nhiều request để làm cạn kiệt `max_views` của liên kết.
   - *Giải pháp:* Tách bước kiểm tra `OptionalAuthMiddleware` và xác thực `share.RequireAuth` thực hiện **trước** bước kiểm tra hiệu lực và `IncrementShareViews`. Nhờ đó request không có JWT hợp lệ bị từ chối với `401 Unauthorized` mà không làm thay đổi `view_count`.
2. **Kiểm thử hết hạn thời gian mà không làm chậm bộ test:**
   - *Thách thức:* Nếu dùng `time.Sleep` để chờ một liên kết hết hạn (ví dụ vài phút), bộ test tích hợp sẽ chạy rất chậm và dễ lỗi trên CI.
   - *Giải pháp:* Thiết kế cơ chế tiêm đồng hồ giả lập (`SetShareClock` trên `serverapp.App` và `share.Service`) tương đồng với `SetTokenClock`, cho phép các ca kiểm thử tiến thời gian tức thì một cách xác định (*deterministic*).

---

## 3. Kiểm thử hệ thống

### 3.1 Phương pháp và công cụ kiểm thử
- **Ngôn ngữ & Framework:** Thư viện chuẩn Go `testing` kết hợp `net/http/httptest` (chạy server HTTP thực tế trong bộ nhớ cho toàn bộ luồng end-to-end).
- **Tổ chức mã kiểm thử:**
  - *Unit test:* đặt cạnh từng module trong `project_02_source/internal/*` (`auth`, `storage`, `api`, `crypto`, `e2ee`, `share`, `client`).
  - *Integration test:* tập trung tại thư mục `project_02_test` (`auth_storage_api_test.go`, `crypto_e2ee_client_test.go`, `share_access_control_test.go`), chạy tự động bằng một lệnh qua `project_02_test/run_tests.ps1` (Windows) hoặc `project_02_test/run_tests.sh` (Linux/macOS).

### 3.2 Bảng tổng hợp các kịch bản kiểm thử

| Nhóm kiểm thử | Tên tệp / ca kiểm thử chính | Kịch bản kiểm chứng | Kết quả kỳ vọng |
|---|---|---|---|
| **Auth & Storage** | `auth_storage_api_test.go` | Đăng ký hợp lệ, trùng username (`409`), đăng nhập sai mật khẩu (`401`), từ chối yêu cầu chứa mật khẩu thô (`400`), rate limiting đăng nhập và đăng ký (`429`), đăng xuất thu hồi JWT kể cả sau khi khởi động lại, đổi khóa phải có `auth_key`, JWT hết hạn / sai thuật toán `alg:none` (`401`), cô lập quyền sở hữu ghi chú (`403`) | Đạt |
| **Client Crypto & E2EE** | `crypto_e2ee_client_test.go` | Mã hóa/giải mã AES-256-GCM, phát hiện sai khóa/sửa bản mã, tính duy nhất của nonce (100 lần liên tiếp), trao đổi khóa X25519 + HKDF tạo cùng `session_key`, mỗi phiên một khóa khác nhau, luồng gửi/nhận E2EE, chỉ xóa bản trên máy chủ sau khi đã ghi tệp, từ chối gói tin bị tráo, không ghi đè tệp có sẵn, tệp khóa ghim hỏng thì dừng gửi | Đạt |
| **Share URL & Access Control** | `share_test.go`, `share_access_control_test.go` | Sinh/kiểm tra chữ ký HMAC của `share_id`, kiểm tra scheme `http`/`https`, phân tích fragment `#k=`, mở link thành công end-to-end, sửa `#k=` gây lỗi AES-GCM, không gửi JWT sang origin khác, chặn vượt `max_views` (`410`), chặn link hết hạn (`410`), chặn thu hồi (`410`), chặn sửa token (`403`), chặn thiếu JWT khi `require_auth=true` (`401` không trừ lượt xem), sửa chính sách trong `db.json` (`403`), 20 yêu cầu song song với `max_views=1` chỉ mở được một lần, goroutine tự xóa dữ liệu hết hạn (vẫn trả `410`) | Đạt |

> **Tổng hợp kết quả chạy bộ kiểm thử (`project_02_test/run_tests.ps1`, Go >= 1.26):** **44/44 unit test** (`project_02_source`) và **24/24 integration test** (`project_02_test`) đều **PASS (68/68)**, `go vet ./...` không có cảnh báo, `scripts/build.ps1` biên dịch thành công `server`, `client` và `noteshare_crypto.wasm`.

---

## 4. Cải tiến tương lai

1. **Nâng cấp tầng lưu trữ sang SQLite / PostgreSQL:** Hiện tại `FileStore` lưu metadata dưới dạng tệp JSON nguyên tử phù hợp cho quy mô vừa và nhỏ; khi số lượng người dùng và ghi chú tăng lớn, có thể triển khai một `Store` mới dùng SQLite (`modernc.org/sqlite`) hoặc PostgreSQL mà không cần sửa tầng API nhờ interface `storage.Store`.
2. **Hỗ trợ Forward Secrecy cho tài khoản lâu dài & đa thiết bị:** Bổ sung cơ chế xoay vòng cặp khóa X25519 định kỳ và mã hóa bản sao khóa riêng bằng cụm từ khôi phục (*recovery phrase*).
3. **PAKE & Authenticated E2EE:** Hệ thống đã tách khóa đăng nhập `auth_key` khỏi `master_key` bằng HKDF. Bước tiếp theo là giao thức PAKE (OPAQUE) để máy chủ độc hại không thể dò mật khẩu yếu ngoại tuyến từ `auth_key`, kết hợp ràng buộc khóa tĩnh người gửi (Noise IK / chữ ký Ed25519) nhằm bảo vệ người dùng ngay cả trước máy chủ độc hại chủ động (xem Phụ lục A.5).
4. **Hạn mức dung lượng & nhật ký kiểm toán (*Audit Log*):** Bổ sung giới hạn dung lượng lưu trữ theo từng người dùng và ghi nhận lịch sử truy cập các liên kết chia sẻ để chủ sở hữu theo dõi.
