# PHẦN BÁO CÁO – CHI TIẾT CÀI ĐẶT MÃ HÓA CLIENT, E2EE & THÁCH THỨC – GIẢI PHÁP

> **Tài liệu nguồn để tổng hợp báo cáo PDF (M7)**
> **Môn học:** Nhập môn mã hóa mật mã – Bộ môn Công nghệ Tri thức
> **Nhóm 10:** 24120070 – Vương Hữu Khang · 24120089 – Tạ Quang Mạnh · 24120091 – Lâm Duy Minh
> **Phụ trách phần này:** 24120091 – Lâm Duy Minh

---

## 1. Chi tiết cài đặt phần Mã hóa phía Client (AES-256-GCM & Key Wrapping)

### 1.1 Lựa chọn chế độ AES-256-GCM
- So sánh chi tiết bốn chế độ phổ biến (ECB, CBC, CTR, GCM) được trình bày tại tài liệu nội bộ `docs/AES_MODES.md`.
- Nhóm chọn **AES-256-GCM** (chế độ mã hóa xác thực có dữ liệu liên kết – AEAD) vì:
  1. Đảm bảo đồng thời **tính bí mật** (mã dòng CTR) và **tính toàn vẹn/xác thực** (thẻ GHASH 128-bit) trong một lượt xử lý duy nhất.
  2. Không cần padding, loại bỏ hoàn toàn lớp tấn công *Padding Oracle* và xử lý trực tiếp mọi định dạng tập tin nhị phân (`.txt`, `.pdf`, `.docx`, ảnh…).
  3. Hỗ trợ **AAD (Additional Authenticated Data)** để ràng buộc bản mã với mã định danh ghi chú (`note_id`), ngăn máy chủ trung gian tráo đổi bản mã giữa các ghi chú khác nhau.
  4. Tận dụng trực tiếp thư viện chuẩn Go (`crypto/aes`, `crypto/cipher`) có tăng tốc phần cứng AES-NI / PCLMULQDQ và cài đặt hằng thời gian (*constant-time*).

### 1.2 Phân cấp khóa (Key Hierarchy) & Quy trình mã hóa/giải mã
Hệ thống áp dụng phân cấp khóa hai tầng phía máy khách (`internal/crypto`):

```mermaid
flowchart TD
    PW["Mật khẩu người dùng + kdf_salt (16B)"] -->|"Argon2id (64 MiB, t=2, p=4)"| MK["master_key (256-bit)"]
    RAND["CSPRNG (crypto/rand)"] -->|"Mỗi ghi chú 1 khóa riêng"| NK["note_key (256-bit)"]
    MK -->|"AES-256-GCM + nonce 96-bit\nAAD = noteshare:keywrap:v1:{note_id}"| WK["wrapped_key (gửi lên Server)"]
    NK -->|"AES-256-GCM + nonce 96-bit\nAAD = noteshare:note:v1:{note_id}"| CT["ciphertext + 128-bit tag (gửi lên Server)"]
    MK -->|"AES-256-GCM\nAAD = noteshare:x25519-privkey:v1:{user}"| EPK["encrypted_private_key (lưu cục bộ & sao lưu)"]
```

- **Sinh khóa & Nonce:** Mỗi ghi chú sinh `note_key` 256-bit độc lập và `nonce` 96-bit (12 byte) ngẫu nhiên từ `crypto/rand`. Do mỗi `note_key` chỉ mã hóa đúng một ghi chú, nguy cơ tái sử dụng cặp `(key, nonce)` bị triệt tiêu theo thiết kế.
- **Bảo vệ khóa ghi chú (`WrapKey` / `UnwrapKey`):** `master_key` được dẫn xuất từ mật khẩu người dùng và `kdf_salt` bằng **Argon2id** (`64 MiB, t=2, p=4`). `note_key` được bọc bằng `master_key` kèm `AAD = "noteshare:keywrap:v1:" + note_id`. Máy chủ chỉ lưu `wrapped_key`, `wrapped_key_nonce`, `ciphertext`, `nonce` — không bao giờ nhận được `master_key` hay `note_key` ở dạng rõ.
- **Tách khóa đăng nhập:** `auth_key = HKDF-SHA256(master_key, "noteshare:auth-key:v1")` là giá trị duy nhất gửi lên máy chủ khi đăng ký/đăng nhập. HKDF là hàm một chiều nên máy chủ không tính ngược được `master_key`.
- **Xóa khóa khỏi bộ nhớ:** Các vùng đệm do chương trình quản lý (`pwBytes`, `master_key`, `note_key`, `session_key`, `plaintext` tạm) được ghi đè bằng `0` (`ZeroBytes`) ngay sau khi dùng nhờ cơ chế `defer`. Đây là biện pháp giảm thiểu, không phải bảo đảm tuyệt đối: chuỗi mật khẩu trong Go/JavaScript, đối tượng khóa riêng của `crypto/ecdh` và các bản sao do bộ thu gom rác tạo ra không ghi đè được.

---

## 2. Chi tiết cài đặt Mã hóa đầu-cuối (E2EE – X25519 & HKDF-SHA256)

Phân hệ `internal/e2ee` triển khai chia sẻ trực tiếp giữa hai người dùng (ví dụ Alice → Bob) theo mô hình **Ephemeral-Static ECDH** (tương tự cơ chế HPKE/IES):

1. **Khóa định danh của người dùng:**
   - Khi đăng ký (`client register`), máy khách sinh cặp khóa **X25519** (`crypto/ecdh`).
   - Khóa công khai 32 byte được gửi lên máy chủ để người khác tra cứu qua `GET /api/users/{username}/pubkey`.
   - Khóa bí mật 32 byte được mã hóa bằng `master_key` (định dạng `nonce (12B) || ciphertext (32B + 16B tag) = 60B`, gắn `AAD` theo username) rồi lưu cục bộ với quyền chỉ chủ sở hữu đọc (`0600`) và sao lưu dạng mã hóa lên máy chủ.

2. **Quy trình gửi ghi chú E2EE (`EncryptForRecipient`):**
   - Người gửi tải khóa công khai X25519 của người nhận (`recipient_pub`) và sinh `message_id` ngẫu nhiên 128-bit.
   - Sinh **cặp khóa tạm thời** `(eph_priv, eph_pub)` mới hoàn toàn cho riêng lần chia sẻ này.
   - Tính bí mật chung `shared_secret = X25519(eph_priv, recipient_pub)`.
   - Dẫn xuất **khóa phiên duy nhất 256-bit** bằng `HKDF-SHA256` (`crypto/hkdf`):
     - `salt = eph_pub || recipient_pub` (64 byte — gắn ngữ cảnh cả hai khóa công khai).
     - `info = "noteshare:e2ee:v1:" + message_id` (gắn mã gói tin vào khóa phiên).
   - Sinh `note_key` 256-bit mới, bọc `note_key` bằng `session_key` (AES-256-GCM, `AAD = "noteshare:e2ee-key:v1:" + message_id`) và mã hóa nội dung ghi chú bằng `note_key` (`AAD = "noteshare:e2ee-payload:v1:" + message_id`).
   - **Hủy khóa ngay sau khi dùng:** `shared_secret`, `session_key`, `note_key` được xóa về `0` ngay trước khi hàm kết thúc; `eph_priv` không bao giờ được lưu ra đĩa.

3. **Quy trình nhận và giải mã (`DecryptFromSender`):**
   - Người nhận mở khóa `recipient_priv` từ tệp mã hóa cục bộ (hoặc bản sao mã hóa từ `/api/me`) bằng `master_key`.
   - Tái tạo `shared_secret = X25519(recipient_priv, eph_pub)` và `session_key = HKDF-SHA256(shared_secret, salt, info)`.
   - Mở khóa `note_key`, giải mã bản mã ghi chú, xóa sạch `shared_secret`, `session_key`, `note_key` khỏi RAM. Tệp được ghi và `fsync` xuống đĩa xong mới xóa gói tin trên hộp thư máy chủ; ghi lỗi thì bản trên máy chủ được giữ nguyên.
   - Máy khách so `message_id` trả về với mã đã yêu cầu, nên máy chủ không thể tráo một gói tin hợp lệ khác.

---

## 3. Ứng dụng Client CLI (`cmd/client`, `internal/client`)

- Cung cấp đầy đủ các lệnh dòng lệnh: `register`, `login`, `upload`, `download`, `send` (hỗ trợ gửi từ `note_id` đã tải lên hoặc trực tiếp từ tập tin với `--file`, kèm `--expire`), `receive` (liệt kê hộp thư hoặc tải + giải mã gói tin E2EE), `list`, `delete` và `logout` (thu hồi JWT trên máy chủ rồi xóa phiên cục bộ).
- Tên tệp do người khác đặt được làm sạch cho cả Windows lẫn Linux (ký tự điều khiển, `:`, tên thiết bị như `CON`). Tệp có sẵn không bao giờ bị ghi đè trừ khi có `--force`.
- Khóa người nhận được ghim ngay từ lần gửi đầu tiên (TOFU) kèm lời nhắc đối chiếu; tệp `known_peers.json` hỏng thì dừng gửi thay vì bỏ qua kiểm tra.
- Phiên làm việc (`session.json`) chỉ lưu JWT, `kdf_salt`, `public_key` và URL máy chủ với quyền `0600`; **tuyệt đối không lưu mật khẩu rõ hay `master_key` xuống đĩa**.
- Xuất lớp vỏ `pkg/clientapp` tương tự `pkg/serverapp` để bộ kiểm thử tích hợp trong `project_02_test` kiểm chứng đầy đủ luồng end-to-end giữa Client và Server qua `httptest`.

---

## 4. Thách thức và giải pháp (phần Mã hóa, E2EE & Client)

1. **Ràng buộc ngữ cảnh gói tin E2EE với `HKDF info` và `AES-GCM AAD`:**
   - *Thách thức:* Ban đầu endpoint `POST /api/inbox` tự sinh `message_id` ở phía máy chủ sau khi nhận bản mã, khiến máy khách không thể đưa `message_id` vào `HKDF info` hoặc `AAD` trước lúc mã hóa.
   - *Giải pháp:* Phối hợp review PR với thành viên phụ trách Server để hỗ trợ trường `message_id` tùy chọn do máy khách sinh trước (16–64 ký tự hợp lệ, chống trùng bằng HTTP `409 Conflict`). Nhờ đó toàn bộ gói tin E2EE được ràng buộc chặt vào `message_id`, ngăn chặn tấn công tráo đổi gói tin giữa các mục inbox.
2. **Bảo vệ khóa riêng X25519 mà không lưu bí mật dạng rõ trên đĩa:**
   - *Thách thức:* Người dùng cần khóa riêng X25519 để giải mã tin nhắn đến ngay cả khi đăng nhập trên phiên mới, nhưng lưu khóa riêng dạng rõ trên ổ cứng sẽ làm mất tính bảo mật nếu máy bị truy cập trái phép.
   - *Giải pháp:* Mã hóa khóa riêng X25519 bằng `master_key` theo định dạng `nonce (12B) || ciphertext (48B)` có gắn `AAD` theo username, lưu cục bộ với quyền `0600` đồng thời sao lưu bản mã lên máy chủ để đồng bộ khi đăng nhập lại.
3. **Tính tương thích khi kiểm thử tích hợp hai module độc lập (`project_02_source` và `project_02_test`):**
   - *Thách thức:* Quy tắc gói `internal/` của Go không cho phép module kiểm thử ngoài import trực tiếp `internal/crypto`, `internal/e2ee`, `internal/client`.
   - *Giải pháp:* Tạo facade mỏng `pkg/clientapp` tái xuất các hàm mật mã và `Client`, giúp `project_02_test/crypto_e2ee_client_test.go` kiểm thử trọn vẹn từ thuật toán đơn lẻ đến luồng Client–Server thực tế và xác minh trực tiếp rằng tệp trên đĩa của máy chủ không hề chứa dữ liệu gốc.
4. **Ghi chú đo đạc & định hướng cải tiến (đóng góp cho M8 & Cải tiến tương lai):**
   - *Đo đạc hiệu năng & overhead:* Khi tổng hợp báo cáo PDF (M8), bổ sung số liệu benchmark cho AES-256-GCM (tệp 1 MiB / 10 MiB; chi phí phụ trợ cố định chỉ +28 byte gồm 12 byte nonce + 16 byte thẻ xác thực GHASH) và thời gian dẫn xuất Argon2id (`64 MiB, t=2, p=4`).
   - *Ẩn mật khẩu nhập tương tác trên TTY:* CLI tắt echo của terminal bằng `golang.org/x/sys` khi nhập mật khẩu trên terminal.
