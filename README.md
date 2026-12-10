# Note-Sharing Application – Đồ án 2 (Nhóm 10)

Ứng dụng chia sẻ ghi chú bảo mật theo mô hình **Client–Server** (mã hóa AES-256-GCM phía client, xác thực Argon2id + JWT, chia sẻ URL tạm thời zero-knowledge `#k=...` và mã hóa đầu-cuối X25519 + HKDF-SHA256).

- **Môn học:** Nhập môn mã hóa mật mã – Bộ môn Công nghệ Tri thức
- **Giảng viên thực hành:** Trần Hải Anh Điền
- **Thành viên Nhóm 10:**
  - `24120070` – Vương Hữu Khang
  - `24120089` – Tạ Quang Mạnh
  - `24120091` – Lâm Duy Minh

**Tài liệu kỹ thuật:**
- Bảng phân công công việc: [PHAN_CONG_CONG_VIEC.md](PHAN_CONG_CONG_VIEC.md)
- Đặc tả REST API: [docs/API.md](docs/API.md)
- So sánh chế độ AES & lý do chọn AES-256-GCM: [docs/AES_MODES.md](docs/AES_MODES.md)
- Đặc tả chia sẻ URL tạm thời & kiểm soát truy cập: [docs/SHARE_URL.md](docs/SHARE_URL.md)

---

## Yêu cầu môi trường

- **Go** `>= 1.24` (kiểm thử trên Go `1.27.1`, thuần Go, không cần CGO).

## Cấu trúc thư mục

```text
Note-sharing-Application/
├── project_02_source/        # Mã nguồn Go (module: noteshare)
│   ├── cmd/server/           # Điểm vào chương trình server
│   ├── cmd/client/           # Điểm vào chương trình client CLI
│   ├── internal/auth/        # Hashing Argon2id + salt/pepper, JWT HS256, rate limiter
│   ├── internal/storage/     # FileStore an toàn luồng (db.json nguyên tử + blob ciphertext)
│   ├── internal/api/         # HTTP router, middleware, handlers (Auth, Notes, E2EE)
│   ├── internal/share/       # Chia sẻ URL tạm thời (#k=), HMAC-SHA256, goroutine dọn dẹp
│   ├── internal/crypto/      # Mã hóa AES-256-GCM & Key Wrapping (Argon2id)
│   ├── internal/e2ee/        # Trao đổi khóa X25519 + HKDF-SHA256
│   ├── internal/client/      # HTTP client, phiên session.json, lệnh quản lý & chia sẻ
│   ├── pkg/serverapp/        # Wrapper khởi tạo server cho cmd/server và httptest
│   └── pkg/clientapp/        # Wrapper xuất API client/crypto/e2ee cho bộ kiểm thử
├── project_02_test/          # Bộ kiểm thử tích hợp, benchmark & script chạy test
├── project_02_report/        # Nội dung bản thảo báo cáo và file PDF nộp bài
├── docs/                     # Đặc tả API, AES modes và chia sẻ URL
└── scripts/                  # Script build, chạy server và đóng gói bài nộp
```

---

## Hướng dẫn biên dịch và sử dụng

### 1. Biên dịch

**Windows (PowerShell):**
```powershell
.\scripts\build.ps1
```

**Linux / macOS:**
```bash
./scripts/build.sh
```

Hoặc biên dịch thủ công:
```bash
cd project_02_source
go build -o ../bin/server ./cmd/server
go build -o ../bin/client ./cmd/client
```

### 2. Cấu hình và chạy Server

Thiết lập các biến môi trường (tham khảo `.env.example`):

**Windows (PowerShell):**
```powershell
$env:AUTH_PEPPER       = "secret-pepper-it-nhat-32-ky-tu-ngau-nhien"
$env:JWT_SECRET        = "secret-jwt-it-nhat-32-ky-tu-ngau-nhien"
$env:SHARE_HMAC_SECRET = "tuy-chon-khoa-hmac-share-it-nhat-16-ky-tu" # bỏ trống sẽ tự dẫn xuất từ JWT_SECRET
$env:SERVER_ADDR       = "127.0.0.1:8080"
$env:DATA_DIR          = ".\data"
.\bin\server.exe
```

**Linux / macOS:**
```bash
export AUTH_PEPPER="secret-pepper-it-nhat-32-ky-tu-ngau-nhien"
export JWT_SECRET="secret-jwt-it-nhat-32-ky-tu-ngau-nhien"
export SERVER_ADDR="127.0.0.1:8080"
export DATA_DIR="./data"
./bin/server
```

Kiểm tra server đang hoạt động:
```bash
curl http://127.0.0.1:8080/api/health
```

#### Chạy Server trên địa chỉ IP mạng nội bộ (LAN) để nhiều máy cùng kết nối

1. Khởi chạy Server lắng nghe trên tất cả card mạng của máy chủ:
   ```powershell
   $env:SERVER_ADDR = "0.0.0.0:8080"
   .\bin\server.exe
   ```
2. Xem địa chỉ IPv4 nội bộ của máy chạy Server (ví dụ `ipconfig` trên Windows hoặc `ip addr` trên Linux, giả sử `192.168.1.50`) và cho phép cổng TCP `8080` qua tường lửa nội bộ (nếu bật Windows Firewall).
3. Từ máy khách khác trong cùng mạng LAN/Wi-Fi, kết nối qua cờ `--server` hoặc biến môi trường `NOTESHARE_SERVER`:
   ```bash
   ./bin/client login --server http://192.168.1.50:8080 -u alice
   ```

### 3. Sử dụng Client CLI

Mọi lệnh hỗ trợ cờ `--server <url>` (mặc định `http://127.0.0.1:8080`, biến môi trường `NOTESHARE_SERVER`) và `--config-dir <dir>` (mặc định `~/.noteshare`, biến môi trường `NOTESHARE_CONFIG_DIR`).

```bash
# 1. Đăng ký tài khoản (tự sinh cặp khóa X25519 và mã hóa khóa riêng cục bộ) & đăng nhập
./bin/client register -u alice
./bin/client login -u alice

# 2. Tải lên tệp bất kỳ (mã hóa AES-256-GCM phía client), liệt kê và tải về giải mã
./bin/client upload path/to/secret.pdf
./bin/client list
./bin/client download <note_id> -o recovered.pdf

# 3. Chia sẻ qua URL tạm thời (khóa nằm trong fragment #k=...), mở link và thu hồi
./bin/client share <note_id> --expire 10m --max-views 3
./bin/client share <note_id> --expire 1h --require-auth
./bin/client list --shares
./bin/client open "<share_url>" -o shared_copy.pdf
./bin/client revoke <share_id>

# 4. Chia sẻ đầu-cuối E2EE (X25519 + HKDF-SHA256) giữa hai người dùng
./bin/client send <note_id> --to bob --expire 24h
./bin/client send path/to/file.txt --file --to bob
./bin/client receive                       # Liệt kê hộp thư đến
./bin/client receive <message_id> -o out.txt

# 5. Xóa ghi chú (tự động xóa kèm các liên kết chia sẻ)
./bin/client delete <note_id>
```

### 4. Chạy kiểm thử và benchmark

**Chạy toàn bộ unit test (20) & integration test (11):**
```powershell
# Windows (PowerShell)
.\project_02_test\run_tests.ps1
```
```bash
# Linux / macOS
./project_02_test/run_tests.sh
```

**Chạy benchmark đo hiệu năng (AES-256-GCM, Argon2id, E2EE X25519+HKDF):**
```bash
cd project_02_test
go test -run=^$ -bench=. -benchmem ./...
```

### 5. Đóng gói và kiểm chứng bài nộp (K11)

Đóng gói file `<MSSV>.zip` đúng cấu trúc `Lab02.pdf` (`project_02_source`, `project_02_report/*.pdf`, `project_02_test`) và tự động kiểm chứng biên dịch + chạy toàn bộ bộ kiểm thử trên bản giải nén sạch:

```powershell
.\scripts\verify_package.ps1
```
