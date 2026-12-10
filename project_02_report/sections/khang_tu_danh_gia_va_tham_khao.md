# PHẦN BÁO CÁO BỔ SUNG – TỰ ĐÁNH GIÁ & TÀI LIỆU THAM KHẢO

> **Bổ sung theo lưu ý của giảng viên cho Đồ án 2 – Nhóm 10**
> **Thành viên:** 24120070 – Vương Hữu Khang · 24120089 – Tạ Quang Mạnh · 24120091 – Lâm Duy Minh
> **Giảng viên thực hành:** Trần Hải Anh Điền

---

## 7. Tự đánh giá

### 7.1 Bảng tự đánh giá mức độ hoàn thành các yêu cầu

| # | Yêu cầu đồ án | Mức độ hoàn thành | Minh chứng & Ghi chú |
|---|---|---|---|
| 1 | Kiến trúc Client–Server, hỗ trợ chạy cục bộ và mạng nội bộ (LAN) | **100%** | Máy chủ HTTP/HTTPS REST (`cmd/server`) hỗ trợ bind `0.0.0.0:8080` trên IP LAN; máy khách CLI (`cmd/client`) kết nối qua `--server http://<IP>:8080`. |
| 2 | Mã hóa phía máy khách (AES, mỗi ghi chú 1 khóa riêng) | **100%** | Cài đặt AES-256-GCM + AAD theo `note_id` (`internal/crypto`), bọc khóa `note_key` bằng `master_key` (Argon2id); kiểm chứng trực tiếp `blobs/*.bin` không chứa bản rõ. |
| 3 | Xác thực người dùng & Quản lý phiên JWT | **100%** | Đăng ký/đăng nhập dùng Argon2id (`64 MiB, t=2, p=4`) + salt 16 B + HMAC-pepper, `DummyVerify`, rate limiting (`429`), JWT HS256 ép chặt thuật toán & thời hạn. |
| 4 | Mã hóa đầu-cuối E2EE giữa hai người dùng | **100%** | Ephemeral-Static X25519 + HKDF-SHA256 (`internal/e2ee`) sinh khóa phiên duy nhất theo từng lần gửi và xóa sạch khỏi RAM ngay sau dùng; máy chủ không đọc được `inbox/*.bin`. |
| 5 | Kiểm soát truy cập tạm thời theo thời gian & metadata | **100%** | URL zero-knowledge `/s/{share_id}#k=...`, ký chống giả mạo HMAC-SHA256, kiểm soát `expires_at`, `max_views`, `require_auth`, `revoked`, và goroutine tự xóa dữ liệu hết hạn. |
| 6 | Kiểm thử, hiệu năng & Báo cáo | **100%** | 20/20 unit test, 11/11 integration test, 8/8 kịch bản binary thật (`server.exe` + `client.exe`), 6 benchmark thực tế và báo cáo PDF đầy đủ 7 mục (không chèn mã nguồn). |

### 7.2 Điểm mạnh, hạn chế và đánh giá chung của nhóm

- **Điểm mạnh:**
  - Bảo đảm thực chất tính chất *Zero-Knowledge Server*: mọi khóa giải mã và khóa riêng chưa mã hóa không bao giờ rời khỏi máy khách dưới dạng rõ; đã xác minh tự động trực tiếp trên tệp lưu trữ máy chủ.
  - Tối thiểu hóa bề mặt phụ thuộc: chỉ dùng 2 thư viện Go bên thứ ba uy tín (`golang.org/x/crypto`, `github.com/golang-jwt/jwt/v5`), biên dịch thuần Go không cần CGO trên Windows/Linux/macOS.
  - Quy trình phát triển qua Pull Request và đánh giá mã nguồn chéo (8 PR trên GitHub) giúp phát hiện và khắc phục kịp thời các lỗi bảo mật tinh vi như rò rỉ JWT khi mở share URL khác nguồn gốc (*cross-origin*), kiểm tra scheme URL, và kiểm tra quyền trên siêu dữ liệu trước khi đọc đĩa.
  - Có số liệu đo đạc benchmark thực nghiệm (AES-256-GCM đạt ~450–499 MB/s trên tệp 10 MiB; Argon2id ~177 ms/lượt) và kịch bản kiểm chứng đóng gói bản nộp sạch (`scripts/verify_package.ps1`).
- **Hạn chế còn tồn tại:**
  - Giao diện người dùng hiện triển khai dạng dòng lệnh (CLI), chưa xây dựng giao diện Web (Frontend JavaScript) để người nhận mở trực tiếp URL `#k=...` trên trình duyệt.
  - Tầng lưu trữ `FileStore` dùng tệp JSON nguyên tử phù hợp cho quy mô nhỏ đến trung bình; khi triển khai quy mô lớn cần chuyển sang SQLite/PostgreSQL thông qua giao diện `storage.Store` đã thiết kế sẵn.
  - Thao tác nhập mật khẩu tương tác trên terminal hiện chưa ẩn ký tự gõ (do tránh kéo thêm phụ thuộc `golang.org/x/term`).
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
