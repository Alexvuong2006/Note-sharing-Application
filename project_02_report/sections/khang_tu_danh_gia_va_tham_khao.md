# PHẦN BÁO CÁO BỔ SUNG – TỰ ĐÁNH GIÁ & TÀI LIỆU THAM KHẢO

> **Bổ sung theo lưu ý của giảng viên cho Đồ án 2 – Nhóm 10**
> **Thành viên:** 24120070 – Vương Hữu Khang · 24120089 – Tạ Quang Mạnh · 24120091 – Lâm Duy Minh
> **Giảng viên thực hành:** Trần Hải Anh Điền

---

## 7. Tự đánh giá

### 7.1 Bảng tự đánh giá mức độ hoàn thành các yêu cầu

| # | Yêu cầu đồ án | Mức độ hoàn thành | Minh chứng & Ghi chú |
|---|---|---|---|
| 1 | Kiến trúc Client–Server, hỗ trợ chạy cục bộ, mạng nội bộ (LAN) và Web SPA | **100%** | Máy chủ HTTP/HTTPS REST (`cmd/server`) hỗ trợ bind `0.0.0.0:8080`, tự biên dịch `noteshare_crypto.wasm` khi chạy từ mã nguồn sạch, phục vụ Web UI và máy khách CLI (`cmd/client`). |
| 2 | Mã hóa phía máy khách (AES, mỗi ghi chú 1 khóa riêng) | **100%** | Cài đặt AES-256-GCM + AAD theo `note_id` (`internal/crypto`), bọc khóa `note_key` bằng `master_key` (Argon2id); kiểm chứng trực tiếp `blobs/*.bin` không chứa bản rõ. |
| 3 | Xác thực người dùng & Quản lý phiên JWT | **100%** | Client chỉ gửi `auth_key` (HKDF từ `master_key`), không gửi mật khẩu; server băm bằng Argon2id (`64 MiB, t=2, p=4`) + salt 16 B + HMAC-pepper, `DummyVerify`, rate limiting (`429` + `TRUSTED_PROXIES`), JWT HS256 ép chặt thuật toán & thời hạn, thu hồi khi đăng xuất. |
| 4 | Mã hóa đầu-cuối E2EE giữa hai người dùng & Kiểm chứng khóa | **100%** | Ephemeral-Static X25519 + HKDF-SHA256 (`internal/e2ee`), xóa sạch khóa phiên khỏi RAM, kèm dấu vân tay 128-bit & mã **Safety Number** đối xứng chống MITM (ghim khóa TOFU lâu dài trên cả CLI và Web). |
| 5 | Kiểm soát truy cập tạm thời theo thời gian & metadata | **100%** | URL zero-knowledge `/s/{share_id}#k=...`, ký chống giả mạo HMAC-SHA256, đàm phán nội dung HTML/JSON không trừ oan lượt xem, kiểm soát `expires_at`, `max_views`, `require_auth`, `revoked`, và goroutine tự xóa dữ liệu hết hạn. |
| 6 | Kiểm thử, CI/CD, hiệu năng & Báo cáo | **100%** | **44/44 unit test**, **24/24 integration test** (**68/68 PASS** với `-race`), GitHub Actions CI, GitHub Pages, 6 benchmark thực tế và báo cáo PDF 30 trang đầy đủ (không chèn mã nguồn). |

### 7.2 Điểm mạnh, hạn chế và đánh giá chung của nhóm

- **Điểm mạnh:**
  - Bảo đảm thực chất tính chất *Zero-Knowledge Server*: mọi khóa giải mã và khóa riêng chưa mã hóa không bao giờ rời khỏi máy khách dưới dạng rõ; đã xác minh tự động trực tiếp trên tệp lưu trữ máy chủ.
  - Tối thiểu hóa bề mặt phụ thuộc: chỉ dùng 3 thư viện ngoài thư viện chuẩn (`golang.org/x/crypto`, `golang.org/x/sys`, `github.com/golang-jwt/jwt/v5`), biên dịch thuần Go không cần CGO trên Windows/Linux/macOS.
  - Quy trình phát triển qua Pull Request và đánh giá mã nguồn chéo (kết hợp GitHub Actions CI `-race`) giúp phát hiện và khắc phục kịp thời các lỗi bảo mật tinh vi như rò rỉ JWT khi mở share URL khác nguồn gốc (*cross-origin*), hạ cấp xác minh khóa riêng lúc đăng nhập, tấn công MITM đổi khóa giữa bước kiểm tra và bước gửi E2EE, cũng như nén `gzip` động giảm 70,2% dung lượng truyền tải WASM.
  - Có số liệu đo đạc benchmark thực nghiệm (AES-256-GCM đạt ~450–499 MB/s trên tệp 10 MiB; Argon2id ~177 ms/lượt), tương thích hai chiều tuyệt đối giữa CLI và giao diện Web SPA (Go WebAssembly chạy trong Web Worker), cùng kịch bản kiểm chứng đóng gói bản nộp sạch (`scripts/verify_package.ps1`).
- **Hạn chế còn tồn tại:**
  - Trong mô hình đe dọa máy chủ trung thực nhưng tò mò (*honest-but-curious*), máy chủ hoàn toàn mù nội dung; tuy nhiên trước máy chủ độc hại chủ động (*actively malicious server*), vẫn còn giới hạn: máy chủ có thể dò mật khẩu yếu ngoại tuyến từ `auth_key`, giả mạo tên người gửi E2EE, hoặc phục vụ mã Web đã bị sửa (hướng nâng cấp PAKE và Authenticated E2EE nêu tại Mục 6 và Phụ lục A.5).
  - Tầng lưu trữ `FileStore` dùng tệp JSON nguyên tử phù hợp cho quy mô nhỏ đến trung bình; khi triển khai quy mô lớn cần chuyển sang SQLite/PostgreSQL thông qua giao diện `storage.Store` đã thiết kế sẵn.
  - E2EE dùng khóa tĩnh dài hạn của người nhận, nên chưa có forward secrecy nếu khóa riêng đó bị lộ.
- **Đánh giá chung & mức độ đóng góp:** Nhóm 10 hoàn thành **100% các yêu cầu bắt buộc** và nhiều cơ chế phòng thủ chiều sâu (rate limiting, timing-attack mitigation, HMAC token signing, TLS fail-closed). Ba thành viên tham gia đồng đều ở cả khâu thiết kế, cài đặt, kiểm thử, review PR chéo và viết báo cáo (**33,3% / thành viên**).

---

## Tài liệu tham khảo

1. Mike Rosulek, *The Joy of Cryptography*, Oregon State University — Chapter 8 (Section 8.5: Block Cipher Modes of Operation: ECB, CBC, CTR), 2021–2025.
2. NIST Special Publication 800-38D, *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*, National Institute of Standards and Technology, 2007.
3. A. Biryukov, D. Dinu, D. Khovratovich, *Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications*, IETF RFC 9106, 2021.
4. M. Jones, J. Bradley, N. Sakimura, *JSON Web Token (JWT)*, IETF RFC 7519, 2015.
5. A. Langley, M. Hamburg, S. Turner, *Elliptic Curves for Security (X25519)*, IETF RFC 7748, 2016; H. Krawczyk, P. Eronen, *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*, IETF RFC 5869, 2010.
6. OWASP Foundation, *Password Storage Cheat Sheet* & *Secure Coding Practices — Quick Reference Guide*, OWASP Cheat Sheet Series.
7. The Go Authors, *Go Standard Library Cryptography Packages (`crypto/aes`, `crypto/cipher`, `crypto/ecdh`, `crypto/hkdf`, `crypto/hmac`, `crypto/subtle`)* và `golang.org/x/crypto/argon2`, https://pkg.go.dev.
8. R. Fielding, M. Nottingham, J. Reschke, *HTTP Semantics (URI Fragments & Status Codes)*, IETF RFC 9110, 2022.
