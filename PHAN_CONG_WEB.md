# PHÂN CÔNG CÔNG VIỆC – GIAI ĐOẠN NÂNG CẤP GIAO DIỆN WEB (NHÁNH `web`)

**Môn học:** Nhập môn mã hóa mật mã – Bộ môn Công nghệ Tri thức  
**Đồ án 2:** Ứng dụng chia sẻ ghi chú bảo mật (*Note-Sharing Application – Web Upgrade*)  
**Nhóm:** 10  
**Giảng viên thực hành:** Trần Hải Anh Điền

| MSSV | Họ và tên | Mảng phụ trách chính (Giai đoạn Web) |
|---|---|---|
| 24120070 | Vương Hữu Khang | Backend Web Adapter (CORS, Static/SPA, Content-Negotiation `/s/{id}`), Build WASM, GitHub Pages CI/CD & Tích hợp |
| 24120089 | Tạ Quang Mạnh | Giao diện Tạo/Quản lý/Mở Link Chia sẻ `#k=...`, Chống XSS/Rò rỉ JWT trên Web & Kiểm thử Tích hợp Web |
| 24120091 | Lâm Duy Minh | Cầu nối Mật mã Trình duyệt (Go WASM + WebCrypto), Khung Web SPA, Giao diện Auth, Kho Ghi chú & E2EE Inbox |

---

## 1. Mục tiêu & Nguyên tắc bất biến khi nâng cấp lên Web

Nâng cấp ứng dụng từ CLI lên **Ứng dụng Web hoàn chỉnh (Frontend JavaScript + Backend Go)** nhưng **giữ nguyên 100% tính đúng đắn theo `Lab02.pdf`, lưu ý của giảng viên và tương thích ngược toàn diện với Client CLI hiện có**:

1. **Bảo toàn 100% nhánh `main`:**
   - Nhánh `main` giữ nguyên trạng thái ổn định đã hoàn thành 100%.
   - Nhánh **`web`** (được tạo từ `main` tại commit `0bc5670`) đóng vai trò là **nhánh tích hợp chính (main thứ 2)** cho toàn bộ giai đoạn làm Web.
   - **Mọi Pull Request của giai đoạn Web BẮT BUỘC trỏ về `--base web`** (không trỏ về `main`). Chỉ khi toàn bộ tính năng Web hoàn tất, kiểm thử xanh 100% và cả nhóm nghiệm thu xong mới mở 1 PR cuối cùng merge `web` → `main`.
2. **Bảo toàn 100% Zero-Knowledge & Mật mã phía Client:**
   - Mọi thao tác dẫn xuất `master_key` (Argon2id `64 MiB, t=2, p=4`), mã hóa/giải mã tệp **AES-256-GCM** (`AAD = noteshare:note:v1:<note_id>`), bọc khóa (`WrapKey`), trao đổi khóa đầu-cuối **Ephemeral X25519 + HKDF-SHA256** và giải mã URL `#k=...` đều chạy **100% bên trong trình duyệt của người dùng**.
   - Server Go tuyệt đối không nhận mật khẩu lưu rõ, không nhận `master_key`, `note_key`, khóa riêng X25519 chưa mã hóa hay phần `#k=...` trên URL.
   - Trình duyệt **không bao giờ lưu mật khẩu rõ hoặc `master_key` xuống `localStorage`** (chỉ lưu JWT và metadata công khai; khóa nhạy cảm chỉ giữ ngắn hạn trong RAM hoặc xóa ngay bằng `ZeroBytes` / `Uint8Array.fill(0)`).
3. **Tương thích hai chiều 100% giữa Web và CLI (`client.exe`):**
   - Tệp tải lên từ Web phải tải về & giải mã được trên CLI và ngược lại.
   - Gói tin E2EE gửi từ Web phải nhận & giải mã được trên CLI và ngược lại.
   - URL chia sẻ `/s/<share_id>#k=...` tạo từ CLI khi dán vào trình duyệt Web phải mở và giải mã trực tiếp được ngay trên trình duyệt (và ngược lại).
4. **Hỗ trợ đồng thời 2 mô hình triển khai (đúng lưu ý của giảng viên):**
   - **Mô hình 1 – All-in-One trên IP / Mạng LAN (HTTP hoặc HTTPS):** Chạy 1 tệp `server` duy nhất (`SERVER_ADDR=0.0.0.0:8080`), máy chủ phục vụ luôn cả giao diện Web tại `http://<IP_LAN>:8080/` lẫn REST API `/api/*` cho các máy trong cùng mạng.
   - **Mô hình 2 – Tách Frontend (GitHub Pages) + Backend (Go Server trên IP):** Thư mục `project_02_source/web/` là tĩnh hoàn toàn nên deploy được trực tiếp lên **GitHub Pages**; người dùng nhập/chọn địa chỉ Backend Go Server trên giao diện và kết nối qua CORS an toàn.
   - **Lưu ý Mixed Content:** Do GitHub Pages chạy trên **HTTPS** (`*.github.io`), trình duyệt sẽ chặn request sang IP LAN chạy HTTP thường (`http://192.168.x.x:8080`, ngoại trừ `localhost`/`127.0.0.1`). Vì vậy khi dùng **Mô hình 2 với IP LAN/VPS**, cần bật TLS trên Go Server (`TLS_CERT_FILE`/`TLS_KEY_FILE`) hoặc đi qua HTTPS tunnel; còn chạy HTTP thuần trong mạng nội bộ thì dùng trực tiếp **Mô hình 1** (`http://<IP_LAN>:8080/`).

---

## 2. Kiến trúc kỹ thuật thống nhất cho bản Web

### 2.1 Giải pháp mật mã trên trình duyệt: Go WebAssembly (`GOOS=js GOARCH=wasm`) + WebCrypto
- Để không phải viết lại thuật toán ở hai ngôn ngữ, tránh lệch định dạng AAD/nonce/HKDF và không kéo thêm thư viện JS bên thứ ba chưa kiểm định, nhóm biên dịch trực tiếp các gói mật mã Go đã kiểm thử (`internal/crypto`, `internal/e2ee`) sang **`project_02_source/web/wasm/noteshare_crypto.wasm`** qua entrypoint mỏng `project_02_source/cmd/wasm`.
- Do Go WASM chạy đơn luồng và `Argon2id` (`64 MiB, t=2, p=4`) tốn ~150–300 ms trên trình duyệt, `crypto_bridge.js` nên nạp WASM trong **Web Worker** (hoặc hiển thị trạng thái loading rõ ràng) để không gây khựng giao diện.
- Các hàm xuất sang JavaScript (dạng Promise / kết quả JSON + `Uint8Array`):
  - `nsDeriveMasterKey(password, kdfSaltB64)` / `nsGenerateRegistrationMaterial(username, password)`
  - `nsEncryptNote(masterKey, noteID, plainBytes)` / `nsDecryptNote(masterKey, noteID, cipherBytes, nonceB64, wrappedKeyB64, wrappedNonceB64)`
  - `nsUnwrapNoteKey(masterKey, noteID, wrappedKeyB64, wrappedNonceB64)` / `nsDecryptWithRawKey(noteKeyB64Url, noteID, cipherBytes, nonceB64)`
  - `nsEncryptE2EE(recipientPubB64, messageID, plainBytes)` / `nsDecryptE2EE(masterKey, username, sealedPrivB64, envelope)`
- Riêng thao tác giải mã nhanh trang chia sẻ công khai `#k=...` có thể dùng trực tiếp `nsDecryptWithRawKey` hoặc `window.crypto.subtle.decrypt` (AES-256-GCM chuẩn).

### 2.2 Xử lý thông minh đường dẫn `/s/{share_id}#k=...` trên trình duyệt
- Hiện tại `GET /s/{share_id}` trả JSON bản mã và tăng `view_count` ngay lập tức. Nếu người dùng mở link này trên trình duyệt, request điều hướng trang HTML đầu tiên sẽ làm mất 1 lượt xem trước khi JS kịp chạy.
- **Thống nhất giải pháp Content-Negotiation & Đường dẫn tài nguyên tĩnh:**
  - Nếu request tới `GET /s/{share_id}` có header `Accept` ưu tiên `text/html` (trình duyệt mở trang) và **không** truyền `?format=json` (hay `Accept: application/json`): Server trả về trang giao diện `index.html` và **KHÔNG tăng `view_count`**.
  - **Xử lý đường dẫn tĩnh không bị 404 giữa `/s/{share_id}` và subpath GitHub Pages (`/Note-sharing-Application/`):** Trong `project_02_source/web/index.html` dùng đường dẫn tương đối (`css/styles.css`, `js/app.js`, `wasm/noteshare_crypto.wasm`) kèm thẻ `<base href="./">` (chạy chuẩn ngay trên GitHub Pages subpath mà không cần sửa lúc deploy). Khi Go Server phục vụ `index.html` tại đường dẫn lồng cấp `/s/{share_id}`, Go Server tự thay `<base href="./">` thành `<base href="/">` ngay trong phản hồi HTML để mọi tệp tĩnh resolve đúng về `/css/...`, `/js/...`, `/wasm/...`.
  - Sau khi trang tải xong, JS đọc `#k=...` từ `window.location.hash` (phần này trình duyệt không gửi lên server) rồi gọi `GET /s/{share_id}` với header `Accept: application/json` (hoặc `?format=json`) → Server thực hiện kiểm tra HMAC, `require_auth`, thời hạn, tăng `view_count` nguyên tử và trả JSON bản mã để JS giải mã.
  - `client.exe open <url>` không gửi `Accept: text/html` nên vẫn nhận JSON như cũ — **không phá vỡ bất kỳ test hay lệnh CLI nào hiện có**.

### 2.3 Cấu trúc thư mục bổ sung trên nhánh `web`

> **Lưu ý cấu trúc nộp bài `Lab02.pdf`:** Đặt thư mục `web/` trực tiếp bên trong `project_02_source/web/` để vừa đảm bảo `scripts/package.ps1` đóng gói trọn vẹn trong đúng 3 thư mục chuẩn (`project_02_source`, `project_02_report`, `project_02_test`), vừa hỗ trợ Go `//go:embed` nếu cần.

```text
Note-sharing-Application/
├── project_02_source/
│   ├── cmd/server/               # Phục vụ thêm static Web UI + CORS + HTML negotiation
│   ├── cmd/client/               # Giữ nguyên 100% CLI 11 lệnh
│   ├── cmd/wasm/                 # [MỚI - Minh] Điểm vào biên dịch Go -> WebAssembly
│   ├── internal/
│   │   ├── api/                  # [Khang] Bổ sung CORS middleware & static/SPA handler
│   │   └── share/                # [Khang + Mạnh] Content-negotiation HTML/JSON cho GET /s/{share_id}
│   └── web/                      # [MỚI] Giao diện Web tĩnh (dùng chung cho Go Server, package.ps1 & GitHub Pages)
│       ├── index.html            # Giao diện SPA (dùng <base href="./"> & đường dẫn tương đối)
│       ├── css/styles.css        # Giao diện sáng/tối rõ ràng, responsive
│       ├── js/
│       │   ├── api.js            # [Minh] HTTP client, quản lý Server URL & JWT session
│       │   ├── crypto_bridge.js  # [Minh] Nạp WASM (Web Worker) + wrapper mật mã & xóa khóa bộ nhớ
│       │   ├── app.js            # [Minh] Luồng Auth, Upload/Download/Delete Notes, E2EE Send/Inbox
│       │   └── share_ui.js       # [Mạnh] Tạo/Quản lý/Thu hồi Share URL & trang mở link #k=...
│       └── wasm/                 # Chứa wasm_exec.js (từ Go SDK) & noteshare_crypto.wasm (build ra)
├── .github/workflows/
│   └── deploy-pages.yml          # [MỚI - Khang] Tự động build WASM & deploy project_02_source/web/ lên GitHub Pages
└── PHAN_CONG_WEB.md
```

---

## 3. Phân công chi tiết từng thành viên

### 3.1 Vương Hữu Khang – `24120070`: Backend Web Adapter, Build WASM, GitHub Pages & Tích hợp

| Mã | Công việc cụ thể | Sản phẩm / Tiêu chí hoàn thành |
|---|---|---|
| **W-K1** | **CORS Middleware (`internal/api`):** Bổ sung cấu hình `CORS_ALLOWED_ORIGINS` (mặc định cho phép same-origin / cấu hình domain GitHub Pages hoặc `*` trong môi trường dev LAN), xử lý preflight `OPTIONS`, cho phép headers `Authorization`, `Content-Type`, `Accept` và expose `Retry-After`. | Frontend chạy từ domain khác (GitHub Pages) gọi được mọi API của Go Server không lỗi CORS. |
| **W-K2** | **Phục vụ giao diện Web tĩnh từ Go Server (`internal/api`, `cmd/server`):** Hỗ trợ cấu hình `WEB_DIR` (mặc định tìm `./project_02_source/web` hoặc `./web`) để phục vụ `/`, `/css/*`, `/js/*`, `/wasm/*` kèm MIME type chuẩn (`application/wasm` cho `.wasm`), tự rewrite `<base href="./">` → `<base href="/">` khi trả HTML ở route lồng cấp `/s/{share_id}`, và security headers phù hợp. | Mở `http://<IP_LAN>:8080/` hoặc `/s/{share_id}#k=...` trên trình duyệt tải đủ CSS/JS/WASM không lỗi 404. |
| **W-K3** | **Content-Negotiation cho `GET /s/{share_id}` (`internal/share`):** Khi `Accept` chứa `text/html` và **không** có `Accept: application/json` hay `?format=json`, trả `index.html` (với `<base href="/">`) mà **không kiểm tra/không trừ `view_count`**; khi gọi lấy JSON (`Accept: application/json` hoặc `?format=json`) thì giữ nguyên logic xác thực & trừ lượt xem hiện tại. | Mở link `/s/{id}#k=...` bằng trình duyệt với `max_views=1` vẫn giải mã thành công đúng 1 lần, lần F5 thứ 2 báo `410 Gone`. |
| **W-K4** | **Kịch bản build WASM & GitHub Pages CI/CD:** Cập nhật `scripts/build.ps1` và `scripts/build.sh` để tự biên dịch `cmd/wasm` ra `project_02_source/web/wasm/noteshare_crypto.wasm` và chép `wasm_exec.js` từ `$(go env GOROOT)/lib/wasm/` (hoặc `misc/wasm/`); viết `.github/workflows/deploy-pages.yml` tự build WASM và deploy `project_02_source/web/` lên GitHub Pages. | Một lệnh `.\scripts\build.ps1` tạo đủ `server.exe`, `client.exe` và `noteshare_crypto.wasm`. |
| **W-K5** | **Kiểm thử Backend Web (`project_02_test`):** Unit/integration test cho CORS preflight, static/WASM MIME type, rewrite `<base href="/">`, và content-negotiation trên `GET /s/{share_id}` (HTML không trừ lượt xem, JSON / `?format=json` trừ đúng lượt xem); đảm bảo toàn bộ 20 unit test + 11 integration test cũ vẫn PASS 100%. | `run_tests.ps1` PASS 100%. |
| **W-K6** | **Tích hợp nhánh `web`, cập nhật tài liệu & đóng gói cuối:** Review PR của Minh & Mạnh trên nhánh `web`, cập nhật `README.md`, `docs/API.md`, kiểm tra `scripts/package.ps1` & `scripts/verify_package.ps1` đóng gói trọn vẹn `project_02_source/web/` (kể cả build WASM sạch), bổ sung mô tả giao diện Web vào báo cáo PDF nếu cần và mở PR cuối merge `web` → `main`. | Nhánh `web` sạch, bản `.zip` chạy đủ cả CLI lẫn Web, sẵn sàng merge về `main`. |

---

### 3.2 Lâm Duy Minh – `24120091`: Cầu nối Mật mã WASM, Khung SPA, Auth, Kho Ghi chú & E2EE

| Mã | Công việc cụ thể | Sản phẩm / Tiêu chí hoàn thành |
|---|---|---|
| **W-M1** | **Module Go WebAssembly (`project_02_source/cmd/wasm`) & `project_02_source/web/js/crypto_bridge.js`:** Gói các hàm trong `internal/crypto` và `internal/e2ee` sang JS (`syscall/js`): Argon2id `DeriveMasterKey`, AES-256-GCM `Encrypt`/`Decrypt` kèm `NoteAAD`/`KeyWrapAAD`, `WrapKey`/`UnwrapKey`, sinh/mở khóa riêng X25519, `EncryptForRecipient` & `DecryptFromSender`; ưu tiên chạy WASM trong **Web Worker** (hoặc kèm loading spinner) để Argon2id `64 MiB` không làm khựng UI và xóa sạch buffer nhạy cảm sau mỗi lời gọi. | Biên dịch sạch với `GOOS=js GOARCH=wasm`; UI mượt; output khớp byte-for-byte với CLI. |
| **W-M2** | **Khung ứng dụng Web SPA (`project_02_source/web/index.html`, `css/styles.css`, `js/api.js`):** Thiết kế giao diện trực quan, hiện đại dùng `<base href="./">` và đường dẫn tài nguyên tương đối (tương thích cả Go Server lẫn subpath GitHub Pages); thanh chọn/cấu hình **Server URL** (tự nhận `window.location.origin` khi chạy chung Go Server, hoặc cho phép nhập `https://<IP_Server>:8080` khi mở từ GitHub Pages); quản lý JWT + thông tin user công khai (không lưu mật khẩu/khóa rõ vào `localStorage`). | Giao diện rõ ràng, chuyển tab mượt, hỗ trợ cả Local/LAN và GitHub Pages. |
| **W-M3** | **Giao diện Đăng ký & Đăng nhập (`web/js/app.js`):** Form đăng ký (sinh `kdf_salt` 16B, sinh cặp khóa X25519, bọc khóa riêng bằng `master_key` ngay trên trình duyệt rồi gọi `POST /api/register`); form đăng nhập (`POST /api/login`, đồng bộ `encrypted_private_key`, hiển thị rõ thời gian chờ khi gặp `429 Retry-After`); nút Đăng xuất xóa sạch phiên. | Đăng ký trên Web → đăng nhập trên CLI (và ngược lại) hoạt động trơn tru. |
| **W-M4** | **Giao diện Kho ghi chú cá nhân (My Notes):** Khu vực kéo-thả / chọn tệp bất kỳ (`.txt`, `.pdf`, `.docx`, ảnh… ≤ 20 MiB), hiển thị tiến trình mã hóa AES-256-GCM trên trình duyệt rồi tải lên `POST /api/notes`; bảng danh sách ghi chú (`filename`, kích thước, số link chia sẻ active, thời gian tạo); nút **Tải về & Giải mã** (nhập mật khẩu mở khóa trong RAM → tải tệp gốc về máy) và nút **Xóa ghi chú**. | Upload tệp nhị phân/PDF trên Web → tải về khớp 100% SHA-256 trên cả Web lẫn CLI. |
| **W-M5** | **Giao diện Chia sẻ Đầu-Cuối E2EE (Send & Inbox):** Gửi ghi chú có sẵn hoặc tệp mới tới `username` người nhận (`GET /api/users/{u}/pubkey` → sinh khóa tạm X25519 + HKDF-SHA256 → `POST /api/inbox`, có tùy chọn thời hạn hết hạn); tab **Hộp thư đến (Inbox)** liệt kê gói tin E2EE, giải mã cục bộ bằng khóa riêng X25519, tải tệp về máy và tùy chọn tự xóa khỏi server sau khi nhận. | Alice gửi từ Web → Bob nhận trên Web hoặc CLI đều giải mã khớp 100% bản gốc. |
| **W-M6** | **Kiểm thử tương thích chéo CLI ↔ Web:** Viết test xác minh định dạng gói tin giữa WASM/Web và CLI đồng nhất 100%. | Toàn bộ test PASS, không rò rỉ khóa rõ. |

---

### 3.3 Tạ Quang Mạnh – `24120089`: Giao diện Chia sẻ URL `#k=...`, Bảo mật Frontend & Kiểm thử E2E Web

| Mã | Công việc cụ thể | Sản phẩm / Tiêu chí hoàn thành |
|---|---|---|
| **W-H1** | **Giao diện Tạo & Quản lý Link Chia sẻ (`project_02_source/web/js/share_ui.js`):** Trên mỗi ghi chú có nút **Chia sẻ URL**: mở modal chọn thời hạn (`10m`, `1h`, `24h`, hoặc tùy chỉnh), giới hạn số lượt xem (`max_views`, `0` = không giới hạn), tùy chọn `require_auth`; mở khóa `note_key` trong RAM, gọi `POST /api/notes/{id}/share`, ghép URL hoàn chỉnh `<origin_hoặc_web_url>/s/<share_id>#k=<base64url(note_key)>` kèm nút **Copy Link**; xem danh sách các link đã tạo của ghi chú (`active`/`expired`/`revoked`, `views=X/Y` hoặc `X/unlimited`) và nút **Thu hồi (`Revoke`)**. | Tạo link, sao chép link, xem danh sách trạng thái và thu hồi ngay trên Web hoạt động chuẩn. |
| **W-H2** | **Trang Mở & Giải mã Link Chia sẻ Công khai (`/s/<share_id>#k=...`):** Tự nhận diện khi người dùng mở trực tiếp đường dẫn `/s/<share_id>#k=...` (hoặc mục "Mở link chia sẻ" trên giao diện); trích khóa từ `window.location.hash` (tuyệt đối không gửi `#k=...` lên server), gọi `GET /s/{share_id}` (`Accept: application/json`), giải mã AES-256-GCM cục bộ trên trình duyệt; hỗ trợ tải tệp gốc về máy (và xem trước an toàn với `.txt`/ảnh nếu phù hợp). Xử lý rõ từng trạng thái lỗi: `401` (nhắc đăng nhập rồi mở lại mà vẫn giữ nguyên `#k=...`), `403` (token sai/giả mạo), `404` (không tồn tại/đã dọn), `410` (hết hạn / hết lượt xem / đã thu hồi). | Link tạo từ CLI mở trên trình duyệt giải mã đúng tệp gốc; link tạo từ Web mở bằng `client.exe open` cũng giải mã đúng tệp gốc. |
| **W-H3** | **Bảo mật Frontend (Chống XSS, Chống Rò rỉ JWT Cross-Origin & Vệ sinh bộ nhớ):** Đảm bảo mọi dữ liệu từ server/người khác (`filename`, `sender_username`, thông báo lỗi, nội dung xem trước) đều render qua `textContent` / DOM API an toàn (tuyệt đối không nối chuỗi `innerHTML` chưa escape); chỉ đính kèm header `Authorization: Bearer` khi mở share URL cùng origin với `ServerURL` đang đăng nhập; làm sạch tên tệp tải về và xóa mảng byte `noteKey` (`noteKey.fill(0)`) ngay sau khi giải mã. | Không dính XSS khi `filename` chứa `<img src=x onerror=...>`; không lộ JWT sang server lạ. |
| **W-H4** | **Bộ kiểm thử tích hợp Web (`project_02_test/web_share_e2e_test.go`):** Kiểm thử tự động toàn bộ luồng Web trên server thật (`httptest`): mở `/s/{id}` bằng trình duyệt (`Accept: text/html`) không làm tăng `view_count`, bước fetch JSON tiếp theo mới tăng `view_count`, kiểm tra CORS headers, kiểm tra link `require_auth` & hết hạn trên luồng Web. | Tất cả test cũ + test Web mới trong `run_tests.ps1` đều PASS. |

---

## 4. Trình tự phối hợp & Quy ước Pull Request trên nhánh `web`

### 4.1 Thứ tự ghép nối để không xung đột
1. **Bước 1 (Khang – W-K1..W-K5):** Mở PR đầu tiên vào `web` cung cấp CORS, static file serving `project_02_source/web/`, content-negotiation cho `GET /s/{share_id}` và script build WASM (`scripts/build.ps1`, `deploy-pages.yml`).
2. **Bước 2 (Minh – W-M1..W-M6):** Mở PR vào `web` cung cấp `cmd/wasm`, khung SPA (`index.html`, `styles.css`, `api.js`, `crypto_bridge.js`, `app.js`) cho Auth, Kho ghi chú và E2EE Inbox (để sẵn hook/container sạch cho `share_ui.js` của Mạnh).
3. **Bước 3 (Mạnh – W-H1..W-H4):** Mở PR vào `web` gắn `project_02_source/web/js/share_ui.js` (tạo/quản lý/thu hồi/mở link `#k=...`), rà soát XSS/JWT origin và bộ test tích hợp Web `web_share_e2e_test.go`.
4. **Bước 4 (Cả nhóm nghiệm thu → Merge `web` vào `main`):** Chạy full bộ kiểm thử CLI + Web + LAN + GitHub Pages; cập nhật báo cáo/README nếu cần; mở PR cuối cùng merge `web` → `main` và đóng gói lại `.zip`.

### 4.2 Quy ước Git & PR cho giai đoạn Web
- Luôn tạo nhánh tính năng từ **`web`** (không tách từ `main`; lưu ý **không** dùng tiền tố `web/` vì Git đã có nhánh `web`, dùng tiền tố `feat/web-`):
  ```bash
  git fetch origin
  git checkout web
  git pull origin web
  git checkout -b feat/web-<mảng>-<mô-tả>
  ```
- Khi tạo Pull Request trên GitHub, **bắt buộc chọn base branch là `web`** (`base: web` ← `compare: feat/web-<mảng>-<mô-tả>`):
  ```bash
  gh pr create --base web --head feat/web-<mảng>-<mô-tả> ...
  ```
- Mọi PR vào `web` vẫn phải đảm bảo:
  1. `.\scripts\build.ps1` biên dịch thành công cả `server`, `client` và `wasm`.
  2. `.\project_02_test\run_tests.ps1` PASS 100% (không làm hỏng bất kỳ tính năng CLI hay test hiện có nào).
  3. Có ít nhất **01 thành viên khác review & approve** trước khi merge vào `web`.

---

## 5. Bảng theo dõi tiến độ nhánh `web`

| Mã công việc | Người phụ trách | Trạng thái | Ghi chú |
|---|---|---|---|
| W-K1 .. W-K5 | Vương Hữu Khang | ✅ Hoàn thành | Đã triển khai CORS, static Web UI (`<base href="/">` rewrite, MIME `application/wasm`), content-negotiation `GET /s/{share_id}`, build WASM, workflow GitHub Pages & bộ test backend Web (PR vào `web`) |
| W-K6 | Vương Hữu Khang | ✅ Hoàn thành | Đã review/merge PR #12 (Minh) & PR #13 (Mạnh) vào `web`, cập nhật `README.md`, `docs/API.md`, `scripts/package.ps1` & `scripts/verify_package.ps1` (kiểm chứng build WASM sạch), kiểm thử toàn bộ 41/41 test PASS và chuẩn bị merge `web` → `main` |
| W-M1 .. W-M6 | Lâm Duy Minh | ✅ Hoàn thành | Đã hoàn thành `cmd/wasm` (Go WASM + unit test), `web/js/crypto_worker.js`, `crypto_bridge.js`, khung SPA (`index.html`, `styles.css`, `api.js`), luồng Auth/My Notes/E2EE (`app.js`), hook cho `share_ui.js` và test tương thích chéo `web_cli_compat_test.go` (PR vào `web`) |
| W-H1 .. W-H4 | Tạ Quang Mạnh | ✅ Hoàn thành | Đã triển khai `project_02_source/web/js/share_ui.js` (tạo/quản lý/thu hồi link `#k=...` và mở giải mã AES-256-GCM qua WebCrypto/WASM), cập nhật `index.html`/`styles.css`, rà soát chống XSS/rò rỉ JWT cross-origin/xóa khóa RAM, và bổ sung `project_02_test/web_share_e2e_test.go` (PR vào `web`) |

Trạng thái: ⬜ Chưa bắt đầu · 🟨 Đang làm · ✅ Hoàn thành · 🟥 Bị chặn

