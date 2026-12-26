# Note-Sharing Application – Đồ án 2 (Nhóm 10)

Ứng dụng chia sẻ ghi chú bảo mật theo mô hình **Client–Server** (mã hóa AES-256-GCM phía client, xác thực Argon2id + JWT, chia sẻ URL tạm thời zero-knowledge `#k=...` và mã hóa đầu-cuối X25519 + HKDF-SHA256), hỗ trợ đầy đủ cả **Client CLI** lẫn **Giao diện Web SPA (Go WebAssembly + WebCrypto)**.

- **Môn học:** Nhập môn mã hóa mật mã – Bộ môn Công nghệ Tri thức
- **Giảng viên thực hành:** Trần Hải Anh Điền
- **Thành viên Nhóm 10:**
  - `24120070` – Vương Hữu Khang
  - `24120089` – Tạ Quang Mạnh
  - `24120091` – Lâm Duy Minh

**Tài liệu kỹ thuật:**
- Bảng phân công công việc (giai đoạn 1 – CLI/Backend): [PHAN_CONG_CONG_VIEC.md](PHAN_CONG_CONG_VIEC.md)
- Bảng phân công công việc (giai đoạn 2 – Web Upgrade): [PHAN_CONG_WEB.md](PHAN_CONG_WEB.md)
- Đặc tả REST API: [docs/API.md](docs/API.md)
- So sánh chế độ AES & lý do chọn AES-256-GCM: [docs/AES_MODES.md](docs/AES_MODES.md)
- Đặc tả chia sẻ URL tạm thời & kiểm soát truy cập: [docs/SHARE_URL.md](docs/SHARE_URL.md)
- Giao diện Web (GitHub Pages): https://alexvuong2006.github.io/Note-sharing-Application/

---

## Yêu cầu môi trường

- **Go** `>= 1.26` (kiểm thử trên Go `1.26.x`, `1.27.1` và `1.27.5`; thuần Go, không cần CGO). Khi chạy trực tiếp `cmd/server` từ mã nguồn giải nén sạch, server tự động biên dịch `noteshare_crypto.wasm` và chép `wasm_exec.js` nếu chưa có.

## Cấu trúc thư mục

```text
Note-sharing-Application/
├── project_02_source/        # Mã nguồn Go (module: noteshare)
│   ├── cmd/server/           # Điểm vào chương trình server (REST API + static Web UI)
│   ├── cmd/client/           # Điểm vào chương trình client CLI
│   ├── cmd/wasm/             # Điểm vào biên dịch mật mã Go sang WebAssembly
│   ├── internal/auth/        # Hashing Argon2id + salt/pepper, JWT HS256, rate limiter
│   ├── internal/storage/     # FileStore an toàn luồng (db.json nguyên tử + blob ciphertext)
│   ├── internal/api/         # HTTP router, CORS, WebUI static handler, middleware, REST handlers
│   ├── internal/share/       # Chia sẻ URL tạm thời (#k=), HMAC-SHA256, HTML/JSON negotiation
│   ├── internal/crypto/      # Mã hóa AES-256-GCM & Key Wrapping (Argon2id)
│   ├── internal/e2ee/        # Trao đổi khóa X25519 + HKDF-SHA256
│   ├── internal/client/      # HTTP client, phiên session.json, lệnh quản lý & chia sẻ
│   ├── pkg/serverapp/        # Wrapper khởi tạo server cho cmd/server và httptest
│   ├── pkg/clientapp/        # Wrapper xuất API client/crypto/e2ee cho bộ kiểm thử
│   └── web/                  # Giao diện Web SPA tĩnh (HTML/CSS/JS + Web Worker WASM)
├── .github/workflows/        # CI (go test -race, vet, WASM, JS check) & deploy Web UI lên GitHub Pages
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

Hoặc biên dịch thủ công (script ở trên đã tự biên dịch cả `server`, `client`, `project_02_source/web/wasm/noteshare_crypto.wasm` với `-ldflags="-s -w"` và chép `wasm_exec.js`):
```bash
cd project_02_source
go build -o ../bin/server ./cmd/server
go build -o ../bin/client ./cmd/client
GOOS=js GOARCH=wasm go build -ldflags="-s -w" -o web/wasm/noteshare_crypto.wasm ./cmd/wasm
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" web/wasm/wasm_exec.js
```

### 2. Cấu hình và chạy Server

Thiết lập các biến môi trường (tham khảo `.env.example`):

**Windows (PowerShell):**
```powershell
function New-Secret { $b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); [Convert]::ToBase64String($b) }
$env:AUTH_PEPPER       = New-Secret   # lưu lại giá trị này: đổi pepper thì mọi tài khoản cũ không đăng nhập được
$env:JWT_SECRET        = New-Secret   # đổi giá trị này thì mọi phiên và link chia sẻ cũ mất hiệu lực
$env:SERVER_ADDR          = "127.0.0.1:8080"
$env:DATA_DIR             = ".\data"
$env:WEB_DIR              = ".\project_02_source\web" # tùy chọn, tự nhận nếu bỏ trống
$env:CORS_ALLOWED_ORIGINS = "https://alexvuong2006.github.io" # tùy chọn, cho mô hình tách Frontend
.\bin\server.exe
```

**Linux / macOS:**
```bash
export AUTH_PEPPER="$(openssl rand -base64 32)"   # lưu lại để dùng cho lần chạy sau
export JWT_SECRET="$(openssl rand -base64 32)"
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

### 3. Sử dụng Giao diện Web (Web SPA)

Giao diện Web chạy 100% mật mã phía trình duyệt (Go WASM trong Web Worker + WebCrypto), tương thích hai chiều hoàn toàn với Client CLI (tệp gốc khuyến nghị `≤ 14 MiB` để bản mã Base64 JSON nằm gọn trong giới hạn `20 MiB`).

- **Mô hình 1 – All-in-One (Local / LAN, khuyến nghị khi chạy HTTP):**
  Sau khi chạy `.\scripts\build.ps1` và khởi động `server`, mở trực tiếp `http://127.0.0.1:8080/` (hoặc `http://<IP_LAN>:8080/` từ máy khác trong cùng mạng). Đường dẫn chia sẻ `/s/<share_id>#k=...` được Go Server tự động trả HTML mà **không trừ lượt xem**, sau đó trình duyệt giải mã cục bộ bằng `#k=`.
- **Mô hình 2 – Tách Frontend (GitHub Pages) + Backend Go:**
  Mở https://alexvuong2006.github.io/Note-sharing-Application/, nhập địa chỉ Go Server vào ô **Server URL** ở thanh trên cùng và cấu hình `CORS_ALLOWED_ORIGINS=https://alexvuong2006.github.io` trên Go Server.
  > **Lưu ý Mixed Content & Demo HTTPS nhanh:** Do GitHub Pages chạy HTTPS, trình duyệt sẽ chặn gọi trực tiếp `http://<IP_LAN>:8080` (ngoại trừ `localhost`/`127.0.0.1`). Khi cần kết nối từ GitHub Pages qua mạng khác (máy khác / 4G), có thể bật TLS (`TLS_CERT_FILE`/`TLS_KEY_FILE`) trên Go Server hoặc chạy nhanh Cloudflare Quick Tunnel (`cloudflared tunnel --url http://127.0.0.1:8080`) kèm đặt `TRUSTED_PROXIES=127.0.0.1,::1` (để rate-limit đọc đúng `CF-Connecting-IP` của từng máy khách thay vì dùng chung `127.0.0.1`) để có ngay URL `https://*.trycloudflare.com` hợp lệ; nếu demo HTTP thuần trong mạng nội bộ LAN thì dùng trực tiếp Mô hình 1 (`http://<IP_LAN>:8080/`).

  > **Lưu ý về ghim khóa E2EE (TOFU):** Khóa công khai của người nhận được ghim ở lần gửi đầu tiên hoặc khi kiểm tra khóa, trên CLI trong `known_peers.json` và trên Web trong `localStorage`. Lần gửi đầu sẽ nhắc bạn đối chiếu Safety Number qua kênh khác. Nếu máy chủ trả về khóa khác, việc gửi bị chặn cho tới khi bạn chủ động chấp nhận khóa mới (`--accept-new` trên CLI, hộp xác nhận trên Web).

### 4. Sử dụng Client CLI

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

# 4. Chia sẻ đầu-cuối E2EE (X25519 + HKDF-SHA256) & đối chiếu/ghim Safety Number chống MITM
./bin/client fingerprint                   # Xem X25519 Key Fingerprint đã xác minh của bạn
./bin/client fingerprint bob               # Xem Safety Number 2 chiều & ghim khóa của bob vào known_peers.json (dùng --accept-new để chấp nhận khóa mới nếu đổi hợp lệ)
./bin/client send <note_id> --to bob --expire 24h
./bin/client send path/to/file.txt --file --to bob --expect-fingerprint <FINGERPRINT>
./bin/client receive                       # Liệt kê hộp thư đến
./bin/client receive <message_id> -o out.txt

# 5. Xóa ghi chú (tự động xóa kèm các liên kết chia sẻ)
./bin/client delete <note_id>

# 6. Đăng xuất: thu hồi JWT trên máy chủ và xóa phiên trên máy này
./bin/client logout
```

- Bỏ `-p` để nhập mật khẩu ở dấu nhắc: ký tự không hiện lên màn hình và không lưu vào lịch sử shell.
- `download`, `open`, `receive` không ghi đè tệp có sẵn. Thêm `--force` nếu muốn thay thế.

**Nâng cấp từ phiên bản cũ:** tài khoản tạo trước khi có `auth_key` cần chạy một lần `client login -u <user> --migrate`. Lệnh này gửi mật khẩu lên server lần cuối để chuyển đổi, nên chỉ chạy với server bạn tin cậy. Link chia sẻ tạo từ phiên bản cũ mất hiệu lực và cần tạo lại.

### 5. Chạy kiểm thử và benchmark

**Chạy toàn bộ unit test (44) & integration test (24):**
```powershell
# Windows (PowerShell)
.\project_02_test\run_tests.ps1
```
```bash
# Linux / macOS
./project_02_test/run_tests.sh
```

**Chạy thử server và CLI thật từ đầu đến cuối (Linux/macOS, cũng chạy trong CI):**
```bash
bash scripts/smoke_test.sh
```

**Chạy benchmark đo hiệu năng (AES-256-GCM, Argon2id, E2EE X25519+HKDF):**
```bash
cd project_02_test
go test -run=^$ -bench=. -benchmem ./...
```

### 6. Đóng gói và kiểm chứng bài nộp (K11 / W-K6)

Đóng gói file `<MSSV>.zip` đúng cấu trúc `Lab02.pdf` (`project_02_source`, `project_02_report/*.pdf`, `project_02_test`) (kèm thư viện trong `vendor/` để biên dịch được khi không có mạng) và tự động kiểm chứng biên dịch + chạy toàn bộ bộ kiểm thử trên bản giải nén sạch:

```powershell
.\scripts\verify_package.ps1
```
