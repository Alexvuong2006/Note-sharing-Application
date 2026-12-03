# Note-Sharing Application – Đồ án 2 (Nhóm 10)

Ứng dụng chia sẻ ghi chú bảo mật theo mô hình **Client–Server** (mã hóa AES-256-GCM phía client, xác thực Argon2id + JWT, chia sẻ URL có giới hạn thời gian và mã hóa đầu-cuối X25519 Diffie-Hellman).

- **Môn học:** Nhập môn mã hóa mật mã – Bộ môn Công nghệ Tri thức
- **Giảng viên thực hành:** Trần Hải Anh Điền
- **Thành viên Nhóm 10:**
  - `24120070` – Vương Hữu Khang
  - `24120089` – Tạ Quang Mạnh
  - `24120091` – Lâm Duy Minh

Xem bảng phân công chi tiết tại [PHAN_CONG_CONG_VIEC.md](PHAN_CONG_CONG_VIEC.md) và đặc tả API tại [docs/API.md](docs/API.md).

---

## Yêu cầu môi trường

- **Go** `>= 1.24` (khuyến nghị Go `1.27+`, không cần CGO — tầng lưu trữ `FileStore` dùng hoàn toàn thư viện chuẩn Go).

## Cấu trúc thư mục

```text
Note-sharing-Application/
├── project_02_source/        # Mã nguồn Go (module: noteshare)
│   ├── cmd/server/           # Điểm vào chương trình server
│   ├── cmd/client/           # Điểm vào chương trình client CLI
│   ├── internal/auth/        # Hashing Argon2id + salt/pepper, JWT, rate limiter
│   ├── internal/storage/     # FileStore (db.json nguyên tử + blob ciphertext)
│   ├── internal/api/         # HTTP router, middleware, handlers (Auth, Notes, E2EE)
│   ├── internal/share/       # Module chia sẻ URL tạm thời (Mạnh)
│   ├── internal/crypto/      # Mã hóa AES-256-GCM & key wrapping (Minh)
│   ├── internal/e2ee/        # Trao đổi khóa X25519 + HKDF (Minh)
│   ├── internal/client/      # Client CLI & gọi API (Minh + Mạnh)
│   └── pkg/serverapp/        # Wrapper khởi tạo server cho cmd/server và httptest
├── project_02_test/          # Bộ kiểm thử tích hợp & script chạy test
├── project_02_report/        # Nội dung báo cáo và file PDF cuối cùng
├── docs/                     # Đặc tả API và tài liệu thiết kế
└── scripts/                  # Script build, chạy server và đóng gói nộp bài
```

## Hướng dẫn biên dịch và chạy nhanh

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

Thiết lập các biến môi trường bí mật (hoặc tham khảo `.env.example`):

**Windows (PowerShell):**
```powershell
$env:AUTH_PEPPER = "secret-pepper-it-nhat-32-ky-tu-ngau-nhien"
$env:JWT_SECRET  = "secret-jwt-it-nhat-32-ky-tu-ngau-nhien"
$env:SERVER_ADDR = "127.0.0.1:8080"
$env:DATA_DIR    = ".\data"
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

### 3. Chạy kiểm thử

**Windows (PowerShell):**
```powershell
.\project_02_test\run_tests.ps1
```

**Linux / macOS:**
```bash
./project_02_test/run_tests.sh
```
