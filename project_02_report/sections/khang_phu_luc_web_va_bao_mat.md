# Phụ lục A: Giao diện Web Zero-Knowledge, Go WebAssembly & Kiểm chứng khóa

## A.1. Kiến trúc Giao diện Web và Tương thích hai chiều CLI ↔ Web
- Biên dịch trực tiếp lõi mật mã Go (`internal/crypto`, `internal/e2ee`) sang WebAssembly (`cmd/wasm/noteshare_crypto.wasm`) chạy trong dedicated **Web Worker** (không làm khựng giao diện khi chạy Argon2id 64 MiB).
- Tương thích tuyệt đối CLI ↔ Web cho AES-256-GCM + AAD (`note_id`), bọc khóa `note_key`, E2EE Ephemeral X25519 + HKDF-SHA256 và liên kết chia sẻ `#k=...`.
- Tối ưu truyền tải & tự động khởi tạo WASM: rút gọn bảng ký hiệu (`-ldflags="-s -w"`, đạt 5,23 MB trên `go1.27.1` và ~3,82 MB trên `go1.26.12` do khác biệt runtime theo phiên bản Go) + nén `gzip` tự động trên máy chủ Go còn **1,56 MB** trên `go1.27.1` (giảm **70,2%**); khi chạy từ gói mã nguồn nộp bài sạch (đã lược bỏ sẵn tệp nhị phân `.wasm`), `cmd/server` tự động biên dịch `./cmd/wasm` và sao chép `wasm_exec.js` từ `GOROOT` ngay lúc khởi động.
- Bảo vệ trình duyệt: `Content-Security-Policy` chặt chẽ (không script nội tuyến), render 100% qua DOM API + `textContent` (chống XSS), không gửi fragment `#k=...` lên máy chủ, và đàm phán nội dung HTML/JSON cho `GET /s/{share_id}` không trừ oan lượt xem.

## A.2. Kiểm chứng khóa công khai E2EE (Key Fingerprint & Safety Number)
- Tính dấu vân tay 128-bit phân tách miền (`SHA-256`) định dạng 8 nhóm 4 ký tự hex viết hoa (`XXXX-XXXX-...`) cho khóa công khai X25519 và mã **Safety Number** đối xứng hai chiều (`SafetyNumber(A, B) == SafetyNumber(B, A)`).
- Đồng nhất giữa CLI (`client fingerprint [--accept-new] [username]`, ghim lâu dài vào `known_peers.json`, từ chối ghi đè khi `KEY CHANGED` và từ chối đăng nhập nếu server bỏ trống `encrypted_private_key` để hạ cấp xác minh) và Web UI (tab **Hộp thư E2EE** → hiển thị fingerprint đã xác minh từ khóa riêng lúc đăng nhập và nút **Kiểm tra khóa** ghim trong `localStorage` theo từng máy chủ và tài khoản, còn hiệu lực sau khi tải lại trang; lần gửi đầu tiên cũng tự ghim và nhắc đối chiếu).

## A.3. Tự động hóa CI/CD, Kiểm thử & Triển khai
- GitHub Actions CI (`.github/workflows/ci.yml`): chạy `go vet` (native & WASM), `go test -race -count=1 ./...`, build WASM rút gọn và `node --check` cho cả 5 tệp JavaScript trên mọi push/PR vào `main`.
- GitHub Pages (`.github/workflows/deploy-pages.yml`): xuất bản tự động giao diện Web tĩnh, kết nối tới máy chủ Go qua CORS an toàn hoặc đường hầm HTTPS (Cloudflare Tunnel).
- Tổng kết kiểm thử tự động: **44 unit tests + 24 integration tests = 68/68 PASS (100%)**, kèm xác minh đóng gói sạch (`scripts/verify_package.ps1`).

## A.5. Giới hạn mô hình đe dọa & Hướng nâng cấp mật mã chuyên sâu
- **Đã thực hiện – tách khóa đăng nhập (Client Key Splitting):** Máy khách gửi `auth_key = HKDF(master_key)` thay cho mật khẩu, nên máy chủ nghe được toàn bộ quá trình đăng nhập cũng không tính ra `master_key`. Máy chủ độc hại vẫn có thể dò mật khẩu yếu ngoại tuyến; muốn chặn cần giao thức PAKE như OPAQUE.
- **Giao diện Web phụ thuộc máy chủ:** Mã JavaScript/WASM do máy chủ phục vụ, nên máy chủ bị chiếm quyền có thể gửi mã đánh cắp mật khẩu. Người dùng cần mức bảo vệ cao hơn nên dùng CLI.
- **Xác thực danh tính người gửi trong E2EE (Authenticated E2EE):** Nâng cấp sang mô hình Noise IK (`DH(Alice_eph, Bob_static) || DH(Alice_static, Bob_static)` vào HKDF + ràng buộc danh tính người gửi/nhận vào AAD) hoặc chữ ký Ed25519 nhằm ngăn máy chủ độc hại mạo danh `sender_username`.
