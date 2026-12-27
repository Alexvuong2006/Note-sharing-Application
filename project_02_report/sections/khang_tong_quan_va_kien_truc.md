# PHẦN BÁO CÁO – TỔNG QUAN ỨNG DỤNG & THIẾT KẾ KIẾN TRÚC

> **Tài liệu nguồn để tổng hợp báo cáo PDF (K10)**
> **Môn học:** Nhập môn mã hóa mật mã – Bộ môn Công nghệ Tri thức
> **Nhóm 10:** 24120070 – Vương Hữu Khang · 24120089 – Tạ Quang Mạnh · 24120091 – Lâm Duy Minh
> **Giảng viên thực hành:** Trần Hải Anh Điền

---

## 1. Tổng quan ứng dụng

### 1.1 Mục tiêu ứng dụng

Ứng dụng **Note-Sharing Application** là nền tảng chia sẻ ghi chú bảo mật theo mô hình **Client–Server**, hoạt động trên cùng một máy (`localhost`) hoặc trong mạng nội bộ (LAN). Trong thiết kế của ứng dụng, một "ghi chú" có thể là bất kỳ tập tin nào (`.txt`, `.pdf`, `.docx`, …) với kích thước tối đa khoảng 14 MiB (giới hạn 20 MiB áp dụng cho gói JSON, trong đó Base64 làm dữ liệu to thêm 1/3).

Ứng dụng giải quyết bài toán cốt lõi: **người dùng cần lưu trữ và chia sẻ tài liệu nhạy cảm qua một máy chủ trung gian nhưng không tin tưởng hoàn toàn vào máy chủ đó**. Cụ thể, hệ thống kết hợp đồng thời bốn lớp bảo mật:

1. **Xác thực người dùng an toàn:** Đăng ký và đăng nhập bằng mật khẩu, nhưng mật khẩu không rời khỏi máy khách: máy chủ chỉ nhận khóa đăng nhập `auth_key` dẫn xuất từ mật khẩu và băm khóa này bằng **Argon2id** kết hợp **salt ngẫu nhiên riêng từng tài khoản** và **pepper bí mật của máy chủ**; duy trì phiên làm việc bằng **JWT (HS256)** có thời hạn.
2. **Mã hóa phía máy khách (Client-side Encryption):** Ghi chú được mã hóa bằng **AES-256-GCM** ngay trên máy khách trước khi tải lên máy chủ, mỗi ghi chú dùng một khóa đối xứng riêng (`note_key`) được bọc bằng khóa chủ (`master_key`) dẫn xuất từ mật khẩu người dùng. Máy chủ chỉ lưu bản mã và khóa đã bọc, không thể giải mã nội dung gốc.
3. **Chia sẻ tạm thời có kiểm soát thời gian truy cập:** Hỗ trợ tạo liên kết URL duy nhất kèm siêu dữ liệu kiểm soát truy cập (thời gian hết hạn, giới hạn lượt xem, trạng thái thu hồi, tùy chọn yêu cầu đăng nhập). Khóa giải mã đặt trong phần fragment (`#k=...`) của URL nên không truyền lên máy chủ.
4. **Mã hóa đầu-cuối (End-to-End Encryption – E2EE):** Cho phép chia sẻ trực tiếp ghi chú giữa hai người dùng thông qua trao đổi khóa **Diffie-Hellman (X25519)** với cặp khóa tạm thời (*ephemeral key pair*) kết hợp **HKDF-SHA256** để tạo khóa phiên duy nhất; khóa phiên bị hủy ngay sau khi sử dụng.

### 1.2 Các chức năng đã triển khai

| Nhóm chức năng | Mô tả chi tiết |
|---|---|
| **Xác thực & Quản lý phiên** | Đăng ký tài khoản có kiểm tra hợp lệ đầu vào và chống trùng tên đăng nhập (không phân biệt hoa/thường); đăng nhập trả về JWT có thời hạn; lấy thông tin hồ sơ và cập nhật khóa công khai X25519. |
| **Lưu trữ ghi chú mã hóa** | Tải lên bản mã AES-256-GCM cùng nonce và khóa đã bọc; liệt kê ghi chú kèm số lượng liên kết chia sẻ đang hoạt động; tải về và xóa ghi chú (kiểm tra chặt quyền chủ sở hữu; xóa ghi chú tự động xóa toàn bộ liên kết chia sẻ đi kèm). |
| **Hỗ trợ E2EE** | Tra cứu khóa công khai X25519 của người dùng khác; gửi, liệt kê, tải và xóa các gói tin mã hóa đầu-cuối trong hộp thư (`inbox`) có hỗ trợ thời hạn tự hết hiệu lực. |
| **Chia sẻ URL tạm thời** | Tạo, xác thực, thu hồi và tự động dọn dẹp liên kết chia sẻ quá hạn hoặc hết lượt xem *(tích hợp qua giao diện mở rộng `ShareRegistrar` của router)*. |
| **Tính năng bảo mật nâng cao** | Giới hạn số lần đăng nhập sai (*sliding-window rate limiting*) theo cả IP và tên đăng nhập (trả mã `429 Too Many Requests` kèm `Retry-After`); cân bằng thời gian phản hồi (*dummy Argon2id verification*) chống dò tên đăng nhập qua kênh thời gian; so sánh băm thời gian hằng (*constant-time comparison*); ghi dữ liệu nguyên tử (*atomic temp-file + fsync + rename*); tự động chèn các HTTP security header (`X-Content-Type-Options`, `X-Frame-Options`, `Cache-Control`); hỗ trợ bật TLS (HTTPS) qua biến môi trường. |

### 1.3 Hướng dẫn biên dịch và chạy từ mã nguồn nộp kèm

**Yêu cầu môi trường:** Cài đặt trình biên dịch **Go** phiên bản từ `1.26` trở lên (kiểm thử trên Go `1.26.x`, `1.27.1` và `1.27.5`). Hệ thống không phụ thuộc CGO hay trình biên dịch C bên ngoài.

**Các bước thực hiện (áp dụng trực tiếp trên gói nộp bài giải nén gồm 3 thư mục `project_02_source`, `project_02_test`, `project_02_report`):**

1. **Biên dịch mã nguồn:**
   - Mở terminal tại thư mục `project_02_source` và biên dịch `go build -o server ./cmd/server`, `go build -o client ./cmd/client` (trên Windows thêm đuôi `.exe`; hoặc chạy `scripts/build.ps1` / `scripts/build.sh` trên kho Git).
   - Khi khởi chạy từ bản nộp sạch chưa có tệp nhị phân `.wasm`, `cmd/server` sẽ tự động biên dịch `./cmd/wasm` sang `web/wasm/noteshare_crypto.wasm` (`-ldflags="-s -w"`) và chép `wasm_exec.js` từ `go env GOROOT` nếu máy có sẵn Go SDK.
2. **Cấu hình biến môi trường cho máy chủ:**
   - Thiết lập hai biến bí mật bắt buộc: `AUTH_PEPPER` (tối thiểu 16 ký tự ngẫu nhiên) và `JWT_SECRET` (tối thiểu 32 ký tự ngẫu nhiên).
   - Các biến tùy chọn: `SERVER_ADDR` (mặc định `127.0.0.1:8080`), `DATA_DIR` (mặc định `./data`), `JWT_TTL` (mặc định `1h`), `TLS_CERT_FILE` và `TLS_KEY_FILE` (khi muốn chạy HTTPS).
3. **Khởi chạy máy chủ và kiểm tra:**
   - Chạy tệp thực thi `server` (hoặc `scripts/run_server.ps1`).
   - Kiểm tra trạng thái hoạt động qua endpoint `GET /api/health` (phản hồi HTTP `200 OK`).
4. **Chạy bộ kiểm thử tự động:**
   - Chạy `project_02_test/run_tests.ps1` (Windows) hoặc `project_02_test/run_tests.sh` (Linux/macOS) để thực thi toàn bộ unit test và integration test.

---

## 2. Thiết kế và kiến trúc

### 2.1 Mục đích và nguyên tắc thiết kế

Kiến trúc hệ thống được xây dựng theo bốn nguyên tắc cốt lõi:

- **Máy chủ không biết nội dung (*Zero-Knowledge Server*):** Mọi thao tác mã hóa/giải mã dữ liệu ghi chú, dẫn xuất `master_key`, bọc/mở khóa `note_key` và trao đổi khóa X25519 đều thực hiện hoàn toàn trên máy khách. Máy chủ không nhận mật khẩu, không nhận khóa giải mã ghi chú và không giữ khóa bí mật X25519 chưa mã hóa. Máy chủ vẫn biết siêu dữ liệu: tên tệp, kích thước, thời điểm và ai gửi cho ai. Với giao diện Web, người dùng còn phải tin máy chủ phục vụ đúng mã JavaScript/WASM.
- **Phòng thủ theo chiều sâu (*Defense-in-Depth*):** Khóa đăng nhập được bảo vệ đồng thời bằng thuật toán tốn bộ nhớ Argon2id, salt ngẫu nhiên 128-bit riêng cho mỗi bản ghi và pepper nằm ngoài cơ sở dữ liệu; lớp truyền tải có thể bật TLS; lớp HTTP giới hạn kích thước request body, từ chối trường JSON lạ và áp dụng rate limiting chống vét cạn.
- **Tách biệt rõ trách nhiệm giữa các phân hệ:** Mã nguồn được tổ chức thành các gói độc lập (`storage`, `auth`, `api`, `share`, `crypto`, `e2ee`, `client`) giao tiếp qua giao diện rõ ràng (`Store`, `ShareRegistrar`, `serverapp.App`), giúp các thành viên phát triển song song, dễ kiểm thử độc lập bằng `httptest` và dễ thay thế tầng lưu trữ khi cần.
- **An toàn mặc định (*Fail-Closed*):** Máy chủ từ chối khởi động nếu thiếu `AUTH_PEPPER`/`JWT_SECRET` hoặc độ dài khóa yếu; middleware JWT kiểm tra tường minh thuật toán `HS256` (loại bỏ lỗ hổng `alg: none` và thuật toán nhầm lẫn); mọi mã định danh tệp đều được kiểm tra biểu thức chính quy để chặn tuyệt đối tấn công *path traversal*.

### 2.2 Sơ đồ kiến trúc tổng thể hệ thống

```mermaid
flowchart LR
    subgraph Client["Máy khách (Client CLI)"]
        CLI["Giao diện dòng lệnh\n(internal/client)"]
        AES["Mã hóa AES-256-GCM\n& Key Wrapping\n(internal/crypto)"]
        E2EE["Trao đổi khóa X25519\n& HKDF-SHA256\n(internal/e2ee)"]
        CLI --> AES
        CLI --> E2EE
    end

    subgraph Server["Máy chủ (HTTP/HTTPS REST Server)"]
        MW["Middleware\n(Recovery, Security Headers,\nJWT HS256 Auth)"]
        API["Bộ định tuyến & Handlers\n(internal/api:\nAuth, Notes, E2EE Inbox)"]
        SHARE["Chia sẻ URL tạm thời\n& Dọn dẹp hết hạn\n(internal/share)"]
        AUTH["Dịch vụ Xác thực\n(internal/auth:\nArgon2id + Pepper,\nJWT, Rate Limiter)"]
        STORE["Tầng Lưu trữ\n(internal/storage:\nFileStore an toàn luồng)"]

        MW --> API
        MW --> SHARE
        API --> AUTH
        API --> STORE
        SHARE --> STORE
        AUTH --> STORE
    end

    subgraph Disk["Lưu trữ cục bộ (DATA_DIR)"]
        DB["Siêu dữ liệu nguyên tử\n(db.json: users, notes,\nshares, inbox)"]
        BLOBS["Tệp bản mã nhị phân\n(blobs/*.bin, inbox/*.bin)"]
    end

    CLI <-->|"JSON qua HTTP/HTTPS\n(Authorization: Bearer JWT)"| MW
    STORE --> DB
    STORE --> BLOBS
```

### 2.3 Các thành phần chính phía máy chủ và thiết kế lưu trữ

| Thành phần | Vị trí | Nhiệm vụ chính |
|---|---|---|
| **HTTP Server & Bootstrap** | `cmd/server`, `pkg/serverapp` | Nạp cấu hình từ biến môi trường, khởi tạo các dịch vụ, thiết lập timeout HTTP, hỗ trợ TLS và tắt máy chủ an toàn (*graceful shutdown*) khi nhận tín hiệu dừng. Đồng thời xuất giao diện `serverapp.App` để bộ kiểm thử tích hợp khởi tạo máy chủ bằng `httptest`. |
| **Tầng API & Middleware** | `internal/api` | Định tuyến các endpoint REST (`/api/register`, `/api/prelogin`, `/api/login`, `/api/logout`, `/api/me`, `/api/notes`, `/api/users/{username}/pubkey`, `/api/inbox`), kiểm tra định dạng JSON nghiêm ngặt, giới hạn kích thước gói tin (1 MiB cho auth, 20 MiB cho ghi chú), xác thực JWT và kiểm tra quyền sở hữu tài nguyên. Cung cấp giao diện `ShareRegistrar` để gắn phân hệ chia sẻ URL. |
| **Tầng Xác thực** | `internal/auth` | Băm khóa đăng nhập `auth_key` theo chuẩn PHC (`Argon2id` với `m=65536 KiB, t=2, p=4`, salt 16 byte, pepper tiền xử lý bằng `HMAC-SHA256`), kiểm tra mật khẩu thời gian hằng, cấp và xác minh JWT `HS256`, thu hồi JWT khi đăng xuất, giới hạn tốc độ đăng nhập/đăng ký theo cửa sổ trượt (đếm trước khi băm nên yêu cầu song song không lách được) và giới hạn 4 lượt Argon2id chạy đồng thời để bộ nhớ không vượt quá khoảng 256 MiB. |
| **Tầng Lưu trữ** | `internal/storage` | Quản lý bốn tập thực thể (`users`, `notes`, `shares`, `inbox`) với cơ chế khóa đọc/ghi (`sync.RWMutex`). Siêu dữ liệu được ghi nguyên tử vào `db.json` (tệp tạm → `fsync` → đổi tên) và tách riêng bản mã nhị phân ra thư mục `blobs/` và `inbox/` nhằm tránh làm phình tệp siêu dữ liệu khi tải tệp lớn. |

**Mô hình dữ liệu logic:**
- **`users`**: `id`, `username` (duy nhất không phân biệt hoa/thường), `password_hash` (chuỗi PHC Argon2id của `auth_key`), `auth_scheme`, `kdf_salt`, `public_key` (X25519 32 byte), `encrypted_private_key` (tùy chọn), `created_at`.
- **`notes`**: `id`, `owner_id`, `filename`, `mime_type`, `nonce` (12 byte), `wrapped_key`, `wrapped_key_nonce` (12 byte), `size_bytes`, `created_at`, `updated_at` (bản mã lưu ở `blobs/<note_id>.bin`).
- **`shares`**: `id`, `note_id`, `owner_id`, `expires_at`, `max_views`, `view_count`, `require_auth`, `revoked`, `token_hmac`, `created_at` (tự động xóa theo tầng khi ghi chú cha bị xóa).
- **`inbox`**: `id`, `sender_id`, `sender_username`, `recipient_id`, `recipient_username`, `note_id`, `filename`, `mime_type`, `ephemeral_public_key`, `encrypted_note_key`, `key_nonce`, `nonce`, `size_bytes`, `expires_at`, `created_at` (bản mã lưu ở `inbox/<message_id>.bin`).

### 2.4 Sơ đồ luồng hoạt động

#### a) Luồng đăng ký tài khoản

```mermaid
sequenceDiagram
    actor User as Người dùng
    participant Client as Máy khách (CLI)
    participant API as Server API
    participant Auth as Auth Service
    participant Store as FileStore

    User->>Client: Nhập username, password
    Client->>Client: Sinh kdf_salt ngẫu nhiên (16B)
    Client->>Client: Dẫn xuất master_key = Argon2id(password, kdf_salt)
    Client->>Client: auth_key = HKDF-SHA256(master_key, "noteshare:auth-key:v1")
    Client->>Client: Sinh cặp khóa X25519; mã hóa priv_key bằng master_key
    Client->>API: POST /api/register (username, auth_key, kdf_salt, pub_key, enc_priv_key)
    API->>Auth: Kiểm tra hợp lệ đầu vào (32B auth_key, 32B pub_key, kdf_salt)
    Auth->>Auth: input = HMAC-SHA256(AUTH_PEPPER, auth_key)
    Auth->>Auth: hash = Argon2id(input, random_salt_16B) -> chuỗi PHC
    Auth->>Store: Lưu User (kiểm tra trùng username không phân biệt hoa/thường)
    alt Username đã tồn tại
        Store-->>API: ErrAlreadyExists
        API-->>Client: 409 Conflict (USERNAME_TAKEN)
    else Thành công
        Store-->>API: User đã lưu (không nhận mật khẩu)
        API-->>Client: 201 Created (user_id, username, kdf_salt, pub_key)
    end
```

#### b) Luồng đăng nhập, Rate Limiting và truy cập tài nguyên bảo vệ bằng JWT

```mermaid
sequenceDiagram
    actor User as Người dùng
    participant Client as Máy khách (CLI)
    participant API as Server API
    participant Limiter as Rate Limiter
    participant Auth as Auth Service
    participant Store as FileStore

    User->>Client: Nhập username, password
    Client->>API: POST /api/prelogin (username)
    API-->>Client: kdf_salt (salt giả ổn định nếu username không tồn tại)
    Client->>Client: master_key = Argon2id(password, kdf_salt); auth_key = HKDF(master_key)
    Client->>API: POST /api/login (username, auth_key)
    API->>Limiter: Giữ trước một lượt theo IP và username
    alt Vượt quá số lượt cho phép
        Limiter-->>API: Từ chối + RetryAfter
        API-->>Client: 429 Too Many Requests (header Retry-After)
    else Được phép
        API->>Store: Tìm User theo username
        alt Không tìm thấy User
            Auth->>Auth: Chạy DummyVerify Argon2id (cân bằng thời gian)
            API-->>Client: 401 Unauthorized (INVALID_CREDENTIALS)
        else Tìm thấy User
            Auth->>Auth: Tính lại Argon2id với AUTH_PEPPER và so sánh constant-time
            alt Sai auth_key (lượt đã giữ được tính là một lần sai)
                API-->>Client: 401 Unauthorized (INVALID_CREDENTIALS)
            else Đúng auth_key
                Auth->>Limiter: Trả lại lượt đã giữ và xóa bộ đếm của username
                Auth->>Auth: Ký JWT HS256 (sub, usr, iss, iat, exp, jti)
                API-->>Client: 200 OK (token, expires_at, user metadata)
            end
        end
    end

    Note over Client,API: Truy cập API ghi chú sau khi đăng nhập
    Client->>API: GET /api/notes (Authorization: Bearer JWT)
    API->>Auth: Xác minh chữ ký HS256, issuer, hạn sử dụng exp
    alt Token thiếu / sai chữ ký / sai thuật toán / hết hạn / đã đăng xuất
        API-->>Client: 401 Unauthorized
    else Token hợp lệ
        API->>Store: Truy vấn ghi chú theo owner_id = claims.sub
        API-->>Client: 200 OK (danh sách siêu dữ liệu ghi chú)
    end
```

#### c) Luồng tải lên, tải xuống ghi chú mã hóa và gửi E2EE Inbox

```mermaid
sequenceDiagram
    participant Alice as Client Alice
    participant Server as Server API & Storage
    participant Bob as Client Bob

    Note over Alice,Server: 1. Lưu trữ ghi chú mã hóa phía client
    Alice->>Alice: Sinh note_id & note_key (256-bit)
    Alice->>Alice: ciphertext = AES-256-GCM(note_key, nonce, file, AAD=note_id)
    Alice->>Alice: wrapped_key = AES-256-GCM(master_key, k_nonce, note_key)
    Alice->>Server: POST /api/notes (note_id, ciphertext, nonce, wrapped_key, k_nonce)
    Server-->>Alice: 201 Created (server chỉ lưu bản mã + khóa bọc)

    Note over Alice,Bob: 2. Chia sẻ trực tiếp bằng E2EE (X25519 + HKDF)
    Alice->>Server: GET /api/users/bob/pubkey
    Server-->>Alice: Trả về bob_pub (32B X25519)
    Alice->>Alice: Sinh khóa tạm (eph_priv, eph_pub)
    Alice->>Alice: shared = X25519(eph_priv, bob_pub); session_key = HKDF(shared)
    Alice->>Alice: Mã hóa note_key / dữ liệu bằng session_key; hủy eph_priv & session_key
    Alice->>Server: POST /api/inbox (to=bob, eph_pub, encrypted_note_key, ciphertext)
    Server-->>Alice: 201 Created (message_id)

    Bob->>Server: GET /api/inbox và GET /api/inbox/{message_id}
    Server-->>Bob: Trả về gói tin mã hóa (chỉ Bob mới được truy cập)
    Bob->>Bob: shared = X25519(bob_priv, eph_pub); session_key = HKDF(shared)
    Bob->>Bob: Kiểm tra message_id đúng với gói đã yêu cầu
    Bob->>Bob: Giải mã, hủy session_key và ghi tệp xuống đĩa
    Bob->>Server: DELETE /api/inbox/{message_id}
```

### 2.5 Công cụ, trình biên dịch và danh sách thư viện sử dụng

Toàn bộ hệ thống sử dụng tối thiểu thư viện bên thứ ba (chỉ 3 thư viện ngoài đã được kiểm chứng rộng rãi trong cộng đồng Go), phần còn lại khai thác trực tiếp thư viện chuẩn của Go nhằm giảm bề mặt tấn công và đảm bảo dễ kiểm định.

| Công cụ / Thư viện | Phiên bản | Vai trò | Đánh giá tiêu chuẩn & khuyến nghị sử dụng |
|---|---|---|---|
| **Go Compiler & Toolchain** (`go`) | `go1.27.1` (`windows/amd64`) | Biên dịch, quản lý module và chạy kiểm thử | Trình biên dịch chính thức của ngôn ngữ Go; hỗ trợ an toàn bộ nhớ (*memory safety*), loại bỏ lỗi tràn bộ đệm (buffer overflow) và biên dịch chéo dễ dàng. |
| **Go Standard Library** (`crypto/aes`, `crypto/cipher`, `crypto/ecdh`, `crypto/hkdf`, `crypto/hmac`, `crypto/sha256`, `crypto/rand`, `crypto/subtle`) | Kèm `go1.27.1` | AES-256-GCM, X25519, HKDF-SHA256, HMAC-SHA256, CSPRNG, so sánh constant-time | Thư viện mật mã chuẩn do đội ngũ Go Security bảo trì, đã qua kiểm toán độc lập (Trail of Bits), cài đặt chống tấn công kênh thời gian và được khuyến nghị cho môi trường sản xuất. |
| **Go Standard Library** (`net/http`, `net/http/httptest`, `testing`) | Kèm `go1.27.1` | Máy chủ HTTP/TLS, định tuyến REST, kiểm thử đơn vị và tích hợp | Chuẩn công nghiệp trong hệ sinh thái Go, hỗ trợ cấu hình timeout đầy đủ và chạy kiểm thử không phụ thuộc hạ tầng ngoài. |
| **`golang.org/x/crypto`** (`argon2`) | `v0.59.0` | Thuật toán băm mật khẩu Argon2id (RFC 9106) | Gói mở rộng chính thức của dự án Go; Argon2id là thuật toán được OWASP khuyến nghị hàng đầu cho lưu trữ mật khẩu nhờ khả năng chống vét cạn bằng GPU/ASIC. |
| **`golang.org/x/sys`** | `v0.50.0` | Ẩn ký tự khi nhập mật khẩu trên terminal của CLI | Gói chính thức của dự án Go cho lời gọi hệ thống cấp thấp; `golang.org/x/crypto` cũng phụ thuộc gói này. |
| **`github.com/golang-jwt/jwt/v5`** | `v5.4.0` | Khởi tạo và xác minh phiên JWT (RFC 7519, HS256) | Thư viện JWT phổ biến và được duy trì tích cực nhất của Go; v5 bổ sung tùy chọn kiểm tra chặt danh sách thuật toán hợp lệ (`WithValidMethods`) và bắt buộc kiểm tra thời hạn (`WithExpirationRequired`). |

---

## 3. Ghi chú kỹ thuật & Thách thức – Giải pháp (phần Server / Auth / Storage)

*(Nội dung hỗ trợ gộp vào mục "Thách thức và giải pháp" chung của báo cáo)*

1. **Lựa chọn tầng lưu trữ không phụ thuộc CGO và tối ưu dung lượng phụ thuộc:**
   - *Thách thức:* Các driver SQLite gắn C (`mattn/go-sqlite3`) yêu cầu trình biên dịch C (GCC/CGO) dễ gây lỗi biên dịch trên máy Windows không cài sẵn MinGW; trong khi driver thuần Go (`modernc.org/sqlite`) kéo theo gói chuyển dịch `modernc.org/libc` rất nặng (~200 MB), làm chậm quá trình tải và biên dịch.
   - *Giải pháp:* Thiết kế tầng lưu trữ trừu tượng qua giao diện `storage.Store` và triển khai `FileStore` hoàn toàn bằng thư viện chuẩn Go: siêu dữ liệu lưu trong `db.json` bằng cơ chế ghi nguyên tử (*temp file → fsync → rename*), bản mã tệp lưu tách biệt trong `blobs/` và `inbox/` kèm kiểm tra biểu thức chính quy mã định danh chống *path traversal*. Nhờ đó chương trình chỉ phụ thuộc đúng 3 thư viện ngoài, biên dịch dưới 2 giây trên mọi hệ điều hành mà vẫn đảm bảo an toàn đồng thời (`sync.RWMutex`) và toàn vẹn dữ liệu khi gặp sự cố đột ngột.
2. **Phòng chống tấn công dò tài khoản và giả mạo JWT:**
   - *Thách thức:* Nếu máy chủ trả về ngay khi không tìm thấy username, kẻ tấn công có thể đo chênh lệch thời gian phản hồi so với lúc chạy Argon2id để dò danh sách người dùng hợp lệ; ngoài ra, cấu hình JWT lỏng lẻo dễ bị tấn công đổi thuật toán (`alg: none`).
   - *Giải pháp:* Bổ sung `DummyVerify` (chạy Argon2id trên băm giả đã tính sẵn khi không tìm thấy tài khoản), kết hợp `subtle.ConstantTimeCompare`, rate limiter theo cả IP lẫn username, và ràng buộc chặt thuật toán `HS256` cùng `iss`/`exp` trong `TokenManager.Verify`.
3. **Tách biệt mô-đun kiểm thử `project_02_test` với quy tắc `internal/` của Go:**
   - *Thách thức:* Theo quy định nộp bài, mã nguồn nằm ở `project_02_source` và bộ kiểm thử nằm ở `project_02_test`, nhưng Go không cho phép mô-đun ngoài import trực tiếp các gói nằm trong `internal/`.
   - *Giải pháp:* Bố trí gói vỏ mỏng `pkg/serverapp` ngay trong `project_02_source` chỉ xuất hàm khởi tạo `App`, `Handler()` và hàm chèn đồng hồ cho kiểm thử hết hạn. Nhờ vậy vừa giữ trọn đóng gói bảo mật của `internal/`, vừa giúp toàn bộ test tích hợp trong `project_02_test` chạy trực tiếp qua `httptest.NewServer`.
4. **Ghi chú định hướng cải tiến (đóng góp cho mục Cải tiến tương lai):**
   - Tách bộ đếm `LoginRateLimiter` sang kho lưu trữ phân tán (như Redis) nếu mở rộng chạy nhiều thực thể máy chủ song song; hiện tại máy chủ đã dọn các khóa hết hạn định kỳ theo cửa sổ trượt để tránh tăng bộ nhớ khi chạy đơn tiến trình.
