# Phụ lục A: Giao diện Web Zero-Knowledge, Go WebAssembly & Kiểm chứng khóa

## A.1. Kiến trúc Giao diện Web và Tương thích hai chiều CLI ↔ Web
- Biên dịch trực tiếp lõi mật mã Go (`internal/crypto`, `internal/e2ee`) sang WebAssembly (`cmd/wasm/noteshare_crypto.wasm`) chạy trong dedicated **Web Worker** (không làm khựng giao diện khi chạy Argon2id 64 MiB).
- Tương thích tuyệt đối CLI ↔ Web cho AES-256-GCM + AAD (`note_id`), bọc khóa `note_key`, E2EE Ephemeral X25519 + HKDF-SHA256 và liên kết chia sẻ `#k=...`.
- Tối ưu truyền tải WASM: rút gọn bảng ký hiệu (`-ldflags="-s -w"`, còn 5,23 MB) + nén `gzip` tự động trên máy chủ Go còn **1,56 MB** (giảm **70,2%**) + `Cache-Control: public, max-age=300`.
- Bảo vệ trình duyệt: `Content-Security-Policy` chặt chẽ (không script nội tuyến), render 100% qua DOM API + `textContent` (chống XSS), không gửi fragment `#k=...` lên máy chủ, và đàm phán nội dung HTML/JSON cho `GET /s/{share_id}` không trừ oan lượt xem.

## A.2. Kiểm chứng khóa công khai E2EE (Key Fingerprint & Safety Number)
- Tính dấu vân tay 128-bit phân tách miền (`SHA-256`) định dạng 8 nhóm 4 ký tự hex viết hoa (`XXXX-XXXX-...`) cho khóa công khai X25519 và mã **Safety Number** đối xứng hai chiều (`SafetyNumber(A, B) == SafetyNumber(B, A)`).
- Đồng nhất giữa CLI (`client fingerprint [username]`, in tự động khi `register`/`login`) và Web UI (tab **Hộp thư E2EE** → hiển thị fingerprint cá nhân và nút **Kiểm tra khóa** đối chiếu với người nhận trước khi gửi), giúp phát hiện tấn công MITM hoặc tráo khóa công khai.

## A.3. Tự động hóa CI/CD, Kiểm thử & Triển khai
- GitHub Actions CI (`.github/workflows/ci.yml`): chạy `go vet` (native & WASM), `go test -race -count=1 ./...`, build WASM rút gọn và `node --check` cho cả 5 tệp JavaScript trên mọi push/PR vào `main`.
- GitHub Pages (`.github/workflows/deploy-pages.yml`): xuất bản tự động giao diện Web tĩnh, kết nối tới máy chủ Go qua CORS an toàn hoặc đường hầm HTTPS (Cloudflare Tunnel).
- Tổng kết kiểm thử tự động: **26 unit tests + 17 integration tests = 43/43 PASS (100%)**, kèm xác minh đóng gói sạch (`scripts/verify_package.ps1`).
