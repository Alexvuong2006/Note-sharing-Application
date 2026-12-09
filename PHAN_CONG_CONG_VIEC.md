# PHÂN CÔNG CÔNG VIỆC – ĐỒ ÁN 2: ỨNG DỤNG CHIA SẺ GHI CHÚ

**Môn học:** Nhập môn mã hóa mật mã – Bộ môn Công nghệ Tri thức
**Nhóm:** 10
**Giảng viên thực hành:** Trần Hải Anh Điền

| MSSV | Họ và tên | Mảng phụ trách chính |
|---|---|---|
| 24120070 | Vương Hữu Khang | Server, xác thực người dùng (Auth), lưu trữ, tích hợp hệ thống |
| 24120089 | Tạ Quang Mạnh | Chia sẻ qua URL tạm thời, kiểm soát truy cập theo thời gian, hạ tầng kiểm thử |
| 24120091 | Lâm Duy Minh | Mã hóa phía client (AES), mã hóa đầu-cuối (Diffie-Hellman), ứng dụng client |

> **Tên file nộp:** `24120070-24120089-24120091.zip` (MSSV sắp theo thứ tự danh sách lớp – cần kiểm tra lại với danh sách lớp trước khi nộp).

---

## 1. Tóm tắt yêu cầu đồ án (từ Lab02.pdf)

Xây dựng nền tảng chia sẻ ghi chú bảo mật theo mô hình **client–server** (chạy trong mạng nội bộ hoặc trên cùng một máy). Ghi chú có thể là **tập tin bất kỳ** (.txt, .pdf, .docx, …), không yêu cầu GUI (CLI là đủ).

| # | Yêu cầu | Nội dung chính |
|---|---|---|
| R1 | Xác thực người dùng | Đăng ký/đăng nhập; mật khẩu lưu bằng **hash + salt (+ pepper)**; quản lý phiên bằng **JWT** |
| R2 | Mã hóa/giải mã phía client | Mã hóa bằng **AES (mode có xác thực, ví dụ GCM)** trước khi upload; **mỗi ghi chú một khóa riêng**; server không đọc được dữ liệu gốc |
| R3 | Giao diện điều khiển | Liệt kê ghi chú, hủy chia sẻ, xóa ghi chú |
| R4 | Giới hạn thời gian truy cập | Tạo URL tạm thời (ID ghi chú, khóa, thời gian hết hạn, metadata khác); xác thực URL; ghi chú **không truy cập được sau khi hết hạn**; server có thể tự xóa dữ liệu hết hạn |
| R5 | Mã hóa đầu-cuối (E2EE) | Trao đổi khóa **Diffie-Hellman** tạo **khóa phiên duy nhất** để mã hóa/giải mã ghi chú được chia sẻ; khóa phiên **bị hủy sau khi dùng** |
| R6 | Kiểm thử | Thư mục test: xác thực (kể cả lỗi), mã hóa/giải mã, link hết hạn, trao đổi khóa & khóa phiên |
| R7 | Báo cáo PDF | Tổng quan, thiết kế & kiến trúc (sơ đồ, tên + phiên bản thư viện/công cụ, **không chèn mã nguồn**), chi tiết cài đặt, thách thức & giải pháp, kiểm thử, cải tiến tương lai |

**Ràng buộc:** chỉ dùng **C++, Rust hoặc Go**; được dùng thư viện mã hóa chuẩn, phổ biến nhưng phải liệt kê trong báo cáo và dùng/cấu hình đúng. Phần nào **không biên dịch được hoặc lỗi thì không có điểm**.

---

## 2. Thống nhất kỹ thuật (đề xuất – chốt trong buổi họp đầu tiên)

### 2.1 Ngôn ngữ & thư viện

**Ngôn ngữ đề xuất: Go (≥ 1.24)** – lý do: thư viện chuẩn có sẵn đầy đủ AES-GCM, X25519, HKDF, HMAC, HTTP server; build một lệnh trên Windows/Linux, ít rủi ro "không biên dịch được".

| Mục đích | Thư viện | Ghi chú |
|---|---|---|
| AES-256-GCM | `crypto/aes`, `crypto/cipher` (stdlib) | Nonce 96-bit ngẫu nhiên, không tái sử dụng nonce |
| Sinh số ngẫu nhiên | `crypto/rand` (stdlib) | Dùng cho khóa, nonce, salt, token |
| Diffie-Hellman | `crypto/ecdh` – X25519 (stdlib) | ECDH trên Curve25519 |
| Dẫn xuất khóa | `crypto/hkdf` (stdlib) | Từ shared secret → khóa phiên |
| Hash mật khẩu / KDF | `golang.org/x/crypto/argon2` | Argon2id + salt + pepper |
| JWT | `github.com/golang-jwt/jwt/v5` | HS256, có `exp`, kiểm tra thuật toán |
| HTTP server | `net/http` (stdlib) | Chạy `localhost`/LAN, có thể bật TLS |
| CSDL | `modernc.org/sqlite` (pure Go, không cần CGO) hoặc lưu file JSON | Chốt ở buổi họp |
| Kiểm thử | `testing`, `net/http/httptest` (stdlib) | |

> Nếu nhóm chọn C++ thay vì Go: thay bằng OpenSSL 3.x / libsodium, cpp-httplib, jwt-cpp, SQLite3, GoogleTest. **Phân công theo mảng bên dưới giữ nguyên.**

### 2.2 Thiết kế mật mã tổng quát (để mọi người code khớp nhau)

- **Mật khẩu (server):** `hash = Argon2id(password + pepper, salt_16B)`; pepper lấy từ biến môi trường của server, không lưu trong CSDL.
- **Khóa ghi chú:** mỗi ghi chú sinh `note_key` 256-bit ngẫu nhiên → `ciphertext = AES-256-GCM(note_key, nonce, file, AAD = note_id)`.
- **Bảo vệ khóa ghi chú:** client dẫn xuất `master_key = Argon2id(password, user_kdf_salt)` → `wrapped_key = AES-GCM(master_key, note_key)`; server chỉ lưu `wrapped_key` (không bao giờ thấy `note_key` / `master_key`).
- **Chia sẻ qua URL:** `http://host:port/s/<share_id>#k=<base64url(note_key)>` – khóa nằm trong **fragment (#)** nên không gửi lên server; server lưu metadata: `expires_at`, `max_views`, `view_count`, `require_auth`, `revoked`. `share_id` là token ngẫu nhiên ≥ 128 bit (có thể ký HMAC).
- **E2EE giữa 2 người dùng:** mỗi user có cặp khóa X25519 (public key đăng ký lên server). Người gửi sinh **cặp khóa tạm (ephemeral)** → `shared = X25519(eph_priv, recipient_pub)` → `session_key = HKDF-SHA256(shared, info = share_id)` → mã hóa `note_key` (hoặc toàn bộ ghi chú) bằng `session_key`; **xóa `eph_priv` và `session_key` khỏi bộ nhớ ngay sau khi dùng**.

### 2.3 Cấu trúc thư mục repo (khớp cấu trúc bài nộp)

```
Note-sharing-Application/
├── project_02_source/        # Mã nguồn
│   ├── cmd/server/           # main của server
│   ├── cmd/client/           # main của client CLI
│   ├── internal/auth/        # Khang
│   ├── internal/storage/     # Khang
│   ├── internal/api/         # Khang (+ Mạnh: route share)
│   ├── internal/crypto/      # Minh
│   ├── internal/e2ee/        # Minh
│   ├── internal/share/       # Mạnh
│   └── internal/client/      # Minh (+ Mạnh: lệnh list/revoke/delete)
├── project_02_test/          # Kiểm thử (Mạnh quản lý)
├── project_02_report/        # Báo cáo (nguồn + PDF)
├── docs/                     # API spec, sơ đồ
└── PHAN_CONG_CONG_VIEC.md
```

---

## 3. Phân công chi tiết

### 3.1 Vương Hữu Khang – 24120070: Server, xác thực & tích hợp

| Mã | Công việc | Sản phẩm / tiêu chí hoàn thành | Hạn |
|---|---|---|---|
| K1 | Khởi tạo dự án: cấu trúc thư mục, `go.mod`, `.gitignore`, script build/run, README hướng dẫn chạy | Clone về chạy `go build ./...` thành công | Tuần 1 |
| K2 | Viết **đặc tả API** (`docs/API.md`): endpoint, request/response JSON, mã lỗi | Cả nhóm review & chốt trước khi code | Tuần 1 |
| K3 | Tầng lưu trữ (`internal/storage`): bảng `users`, `notes`, `shares`; lưu ciphertext dạng file/BLOB | Có hàm CRUD cho user/note/share, dùng chung cho Mạnh | Tuần 1 |
| K4 | **Đăng ký**: kiểm tra input, Argon2id + salt ngẫu nhiên + pepper, chống trùng username, lưu public key X25519 và `kdf_salt` của user | `POST /api/register` hoạt động, mật khẩu không lưu dạng rõ | Tuần 1–2 |
| K5 | **Đăng nhập & JWT**: so sánh hash thời gian hằng (constant-time), cấp JWT có `exp`, middleware xác thực, từ chối token sai/hết hạn/sai thuật toán; giới hạn số lần đăng nhập sai (rate limit đơn giản) | `POST /api/login`, các API ghi chú yêu cầu `Authorization: Bearer` | Tuần 2 |
| K6 | API ghi chú: upload ciphertext + `wrapped_key`, tải về, liệt kê, xóa (chỉ chủ sở hữu) | `POST/GET/DELETE /api/notes` | Tuần 2 |
| K7 | API hỗ trợ E2EE: lấy public key của user khác, hộp thư nhận ghi chú chia sẻ (inbox) | `GET /api/users/{name}/pubkey`, `GET /api/inbox` – phối hợp với Minh | Tuần 2 |
| K8 | **Tích hợp** client–server, review Pull Request, xử lý xung đột merge | Chạy demo end-to-end đầy đủ | Tuần 3 |
| K9 | Unit test cho module auth/storage (đặt trong `project_02_test`) | Test đăng ký trùng, sai mật khẩu, JWT hết hạn/giả mạo… | Tuần 2–3 |
| K10 | Báo cáo: mục **Tổng quan ứng dụng** + **Thiết kế & kiến trúc** (sơ đồ kiến trúc, sơ đồ luồng đăng ký/đăng nhập, bảng thư viện + phiên bản, trình biên dịch/Go version) | Nộp nội dung cho Minh tổng hợp | Tuần 3 |
| K11 | Đóng gói bài nộp `.zip` đúng cấu trúc, kiểm tra build trên máy sạch | File zip cuối cùng | Cuối tuần 3 |

### 3.2 Lâm Duy Minh – 24120091: Mã hóa phía client, E2EE & client CLI

| Mã | Công việc | Sản phẩm / tiêu chí hoàn thành | Hạn |
|---|---|---|---|
| M1 | Tìm hiểu & so sánh các mode AES (ECB, CBC, CTR, GCM…), chọn **AES-256-GCM** và lý giải (bảo mật + toàn vẹn) | Ghi chú ngắn trong `docs/` – dùng lại cho báo cáo | Tuần 1 |
| M2 | Module `internal/crypto`: `GenerateKey`, `Encrypt/Decrypt` (AES-GCM, nonce ngẫu nhiên, AAD), mã hóa/giải mã **file bất kỳ** | Giải mã sai khóa / dữ liệu bị sửa → báo lỗi | Tuần 1 |
| M3 | Dẫn xuất `master_key` từ mật khẩu (Argon2id + `kdf_salt`), **wrap/unwrap `note_key`**; xóa khóa khỏi bộ nhớ sau khi dùng | Server không bao giờ nhận khóa ở dạng rõ | Tuần 1–2 |
| M4 | Module `internal/e2ee`: sinh/lưu cặp khóa X25519 của user (private key lưu cục bộ, được mã hóa bằng `master_key`), ECDH với khóa tạm, HKDF → `session_key`, **hủy khóa phiên sau khi dùng** | Hai bên tính ra cùng `session_key`; mỗi lần chia sẻ một khóa phiên khác nhau | Tuần 2 |
| M5 | Client CLI (`cmd/client`): `register`, `login` (lưu JWT cục bộ), `upload <file>`, `download <id>`, `send <id> --to <user>` (E2EE), `receive` | Gọi đúng API của Khang theo `docs/API.md` | Tuần 2 |
| M6 | Unit test: mã hóa → giải mã ra đúng dữ liệu gốc, sai khóa/sửa ciphertext bị phát hiện, nonce không lặp, trao đổi khóa DH khớp, khóa phiên khác nhau giữa các phiên | Test đặt trong `project_02_test` | Tuần 2–3 |
| M7 | Báo cáo: mục **Chi tiết cài đặt** (phần mã hóa, E2EE, các trick/tối ưu + số liệu đo được) + **Thách thức & giải pháp** (phần của mình) | Nội dung báo cáo | Tuần 3 |
| M8 | **Tổng hợp & trình bày báo cáo PDF** (gom nội dung của 3 người, thống nhất định dạng, mục lục, sơ đồ) | `project_02_report/*.pdf` | Cuối tuần 3 |

### 3.3 Tạ Quang Mạnh – 24120089: Chia sẻ URL tạm thời, kiểm soát truy cập & kiểm thử

| Mã | Công việc | Sản phẩm / tiêu chí hoàn thành | Hạn |
|---|---|---|---|
| H1 | Thiết kế định dạng **URL chia sẻ** & metadata (`share_id`, `expires_at`, `max_views`, `require_auth`, `revoked`); khóa đặt trong fragment `#k=` | Tài liệu `docs/SHARE_URL.md` được cả nhóm duyệt | Tuần 1 |
| H2 | Module `internal/share`: **tạo URL** (token ngẫu nhiên ≥128 bit, có thể ký HMAC chống giả mạo) | `POST /api/notes/{id}/share` trả về URL | Tuần 1–2 |
| H3 | **Xác thực URL** phía server: kiểm tra chữ ký/tồn tại, hết hạn, vượt số lượt xem, đã bị thu hồi, yêu cầu đăng nhập → trả lỗi phù hợp (403/404/410) | `GET /s/{share_id}` chỉ trả ciphertext khi hợp lệ | Tuần 2 |
| H4 | **Thu hồi chia sẻ** & **tự động xóa dữ liệu hết hạn** (goroutine dọn dẹp định kỳ) | `DELETE /api/shares/{id}`; link hết hạn biến mất khỏi CSDL | Tuần 2 |
| H5 | Lệnh client: `list` (ghi chú + trạng thái chia sẻ), `share <id> --expire 10m --max-views 3`, `open <url>` (tải + giải mã bằng khóa trong fragment), `revoke <share_id>`, `delete <id>` | Phối hợp với Minh trong `internal/client` | Tuần 2 |
| H6 | **Quản lý thư mục `project_02_test`**: khung test, test tích hợp end-to-end (server chạy bằng `httptest`), script chạy toàn bộ test (`run_tests.ps1` / `run_tests.sh`) | Một lệnh chạy được toàn bộ test của nhóm | Tuần 2–3 |
| H7 | Test giới hạn truy cập: link hết hạn không truy cập được, vượt lượt xem, link bị thu hồi, link bị sửa token, link yêu cầu đăng nhập khi chưa có JWT | Tất cả test pass | Tuần 3 |
| H8 | Báo cáo: mục **Kiểm thử** (phương pháp, công cụ, bảng kết quả, ảnh chụp) + **Cải tiến tương lai** + phần chia sẻ URL trong **Chi tiết cài đặt / Thách thức** | Nội dung báo cáo | Tuần 3 |

---

## 4. Ma trận trách nhiệm theo yêu cầu đề

(**C** = chịu trách nhiệm chính, **H** = hỗ trợ / review)

| Yêu cầu | Khang | Minh | Mạnh |
|---|:---:|:---:|:---:|
| R1 – Xác thực người dùng | C | H | |
| R2 – Mã hóa/giải mã client (AES) | H | C | |
| R3 – Giao diện điều khiển (list/revoke/delete) | H | H | C |
| R4 – URL tạm thời, giới hạn thời gian | H | | C |
| R5 – E2EE Diffie-Hellman | H | C | |
| R6 – Kiểm thử | H | H | C |
| R7 – Báo cáo PDF | H | C | H |
| Tích hợp, đóng gói bài nộp | C | | H |

---

## 5. Kế hoạch theo tuần (3 tuần)

> Mốc ngày tạm tính từ 03/12/2026; **hạn nộp chính thức xem trên trang môn học**.

| Tuần | Thời gian | Mục tiêu | Mốc kiểm tra |
|---|---|---|---|
| 1 | 03/12 – 09/12 | Chốt ngôn ngữ, API, định dạng URL; dựng khung dự án; module crypto & storage cơ bản; đăng ký | Build được; demo mã hóa/giải mã file cục bộ |
| 2 | 10/12 – 16/12 | Đăng nhập + JWT, API ghi chú, chia sẻ URL, E2EE, client CLI; viết unit test | Demo: đăng ký → đăng nhập → upload → share URL → mở URL |
| 3 | 17/12 – 23/12 | Tích hợp, test tích hợp, sửa lỗi; viết báo cáo; đóng gói | Toàn bộ test pass; báo cáo PDF hoàn chỉnh; zip đúng cấu trúc |

**Họp nhóm:** 2 buổi/tuần (ví dụ tối thứ Hai & thứ Năm, ~30 phút) – báo cáo tiến độ, vướng mắc, cập nhật bảng ở mục 7.

---

## 6. Quy ước làm việc trên GitHub

- **Không commit trực tiếp lên `main`** (trừ tài liệu khởi tạo). Mỗi công việc tạo nhánh riêng: `feature/<mảng>-<mô-tả>` – ví dụ `feature/auth-jwt`, `feature/crypto-aesgcm`, `feature/share-url`.
- Mở **Pull Request** vào `main`, cần **ít nhất 1 thành viên khác review** trước khi merge; PR phải build được và test pass.
- Commit message dạng: `feat: ...`, `fix: ...`, `test: ...`, `docs: ...`, `refactor: ...`.
- **Không commit bí mật:** pepper, JWT secret, khóa riêng, CSDL thật → để trong `.env`/biến môi trường và thêm vào `.gitignore`.
- Mỗi công việc ở mục 3 nên tạo 1 **GitHub Issue** với đúng mã (K1, M2, H3…) để theo dõi.

### Định nghĩa "Hoàn thành" (Definition of Done)
1. Code build được, không lỗi.
2. Có unit test cho phần mình làm và test pass.
3. Đã được review và merge vào `main`.
4. Đã viết ghi chú ngắn (thiết kế, thư viện + phiên bản, khó khăn gặp phải) để đưa vào báo cáo.

---

## 7. Bảng theo dõi tiến độ

| Mã | Người phụ trách | Trạng thái | Ghi chú |
|---|---|---|---|
| K1–K10 | Vương Hữu Khang | ✅ Hoàn thành | Đã merge PR #1 (Server, Storage, Auth/JWT, Notes/E2EE API, K9, K10); đã review & merge PR #2 (Minh), PR #4 (Mạnh); hoàn tất tích hợp end-to-end (K8), benchmark thực tế và đồng bộ tài liệu |
| K11 | Vương Hữu Khang | ✅ Hoàn thành | Đã đóng gói `24120070-24120089-24120091.zip` đúng chuẩn `Lab02.pdf`, bổ sung `scripts/verify_package.ps1` và kiểm chứng build + `run_tests.ps1` (20/20 unit + 11/11 integration PASS) trên thư mục giải nén sạch |
| M1–M7 | Lâm Duy Minh | ✅ Hoàn thành | Đã merge PR #2 vào `main` (`docs/AES_MODES.md`, `internal/crypto`, `internal/e2ee`, `internal/client`, `pkg/clientapp`, `cmd/client`, test M6 và bản thảo báo cáo M7) |
| M8 | Lâm Duy Minh | ✅ Hoàn thành | Đã tổng hợp và xuất báo cáo PDF hoàn chỉnh tại `project_02_report/Bao_Cao_Do_An_02_Nhom_10.pdf` (nhánh `docs/report-pdf-m8`, sẵn sàng cho bước đóng gói K11) |
| H1–H8 | Tạ Quang Mạnh | ✅ Hoàn thành | Đã merge PR #4 vào `main` (`docs/SHARE_URL.md`, `internal/share`, tích hợp `serverapp`/`cmd/server`, lệnh CLI `share`/`open`/`revoke`/`list`, test H6–H7 và bản thảo báo cáo H8) |

Trạng thái: ⬜ Chưa bắt đầu · 🟨 Đang làm · ✅ Hoàn thành · 🟥 Bị chặn
