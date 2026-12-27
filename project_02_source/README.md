# NoteShare – mã nguồn (Nhóm 10)

Ứng dụng chia sẻ ghi chú mã hóa đầu-cuối, viết bằng Go. Cần **Go >= 1.26**, không cần CGO. Bản nộp kèm sẵn thư viện trong `vendor/` nên biên dịch được khi không có mạng.

Các lệnh dưới đây chạy trong thư mục `project_02_source`.

## Biên dịch

```bash
go build -o server.exe ./cmd/server
go build -o client.exe ./cmd/client
```

Trên Linux/macOS bỏ đuôi `.exe`.

## Chạy server

Server cần hai bí mật ngẫu nhiên và từ chối khởi động nếu thiếu hoặc còn giá trị mẫu `change-me-...`.

Windows (PowerShell):

```powershell
function New-Secret { $b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); [Convert]::ToBase64String($b) }
$env:AUTH_PEPPER = New-Secret
$env:JWT_SECRET  = New-Secret
.\server.exe
```

Linux/macOS:

```bash
AUTH_PEPPER="$(openssl rand -base64 32)" JWT_SECRET="$(openssl rand -base64 32)" ./server
```

Muốn dùng lại dữ liệu ở lần chạy sau thì phải giữ nguyên hai giá trị này. Dữ liệu nằm trong `./data` (đổi bằng `DATA_DIR`), địa chỉ mặc định là `127.0.0.1:8080` (đổi bằng `SERVER_ADDR`).

Giao diện Web mở tại http://127.0.0.1:8080/. Lần chạy đầu server tự biên dịch phần mật mã sang WebAssembly nên khởi động chậm hơn.

## Dùng client

```bash
./client register -u alice
./client login -u alice
./client upload ghichu.pdf
./client list
./client download <note_id>
./client share <note_id> --expire 10m --max-views 3
./client open "<share_url>"
./client revoke <share_id>
./client fingerprint bob
./client send <note_id> --to bob
./client receive
./client delete <note_id>
./client logout
```

`./client help` liệt kê mọi tùy chọn.

## Chạy test

```bash
go test ./...
cd ../project_02_test && go test ./...
```

Trong file zip nộp bài, `project_02_test/vendor/noteshare` là bản sao của `project_02_source` lúc đóng gói. Nếu sửa mã nguồn rồi chạy lại integration test, hãy dùng `go test -mod=mod ./...` (hoặc chạy lại `go mod vendor` trong `project_02_test`) để Go không dùng bản sao cũ.

## Cấu trúc

| Thư mục | Nội dung |
|---|---|
| `cmd/server`, `cmd/client`, `cmd/wasm` | Chương trình server, CLI và mô-đun mật mã cho trình duyệt |
| `internal/crypto` | AES-256-GCM, Argon2id, bọc khóa, tách `auth_key` |
| `internal/e2ee` | X25519 + HKDF-SHA256, Safety Number |
| `internal/auth`, `internal/api`, `internal/share`, `internal/storage` | Xác thực, REST API, link tạm thời, lưu trữ |
| `internal/client` | Logic phía client |
| `web` | Giao diện Web |
