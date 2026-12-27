# PHẦN BÁO CÁO BỔ SUNG – SỐ LIỆU ĐO ĐẠC THỰC TIỄN & KẾT QUẢ TÍCH HỢP (K8)

> **Tài liệu số liệu thực nghiệm hỗ trợ tổng hợp báo cáo PDF (M8)**
> **Môn học:** Nhập môn mã hóa mật mã – Bộ môn Công nghệ Tri thức
> **Nhóm 10:** 24120070 – Vương Hữu Khang · 24120089 – Tạ Quang Mạnh · 24120091 – Lâm Duy Minh
> **Giảng viên thực hành:** Trần Hải Anh Điền

---

## 1. Số liệu benchmark hiệu năng và tối ưu hóa (phần Chi tiết cài đặt)

### 1.1 Môi trường đo đạc
- **Hệ điều hành / Kiến trúc:** Windows 64-bit (`windows/amd64`)
- **Trình biên dịch:** Go `go1.27.1`
- **CPU:** Intel(R) Core(TM) i7-3537U @ 2.00GHz (4 luồng)
- **Công cụ đo:** `go test -run=^$ -bench=. -benchmem -benchtime=500ms .` tại thư mục `project_02_test` (`benchmark_test.go`)

### 1.2 Bảng kết quả đo thực tế

| Phép toán mật mã | Kích thước dữ liệu | Thời gian trung bình / lượt | Thông lượng | Bộ nhớ cấp phát / lượt | Số lần cấp phát |
|---|---|---|---|---|---|
| **AES-256-GCM Mã hóa** (`Encrypt`) | 1 MiB | 2,64 ms | **397,87 MB/s** | ~1,01 MiB | 4 |
| **AES-256-GCM Giải mã** (`Decrypt`) | 1 MiB | 2,65 ms | **395,76 MB/s** | ~1,00 MiB | 3 |
| **AES-256-GCM Mã hóa** (`Encrypt`) | 10 MiB | 23,30 ms | **450,05 MB/s** | ~10,01 MiB | 4 |
| **AES-256-GCM Giải mã** (`Decrypt`) | 10 MiB | 21,00 ms | **499,22 MB/s** | ~10,00 MiB | 3 |
| **Argon2id dẫn xuất khóa / băm mật khẩu** (`64 MiB, t=2, p=4`) | Mật khẩu + salt 16 B | **177,24 ms** | — | 64,01 MiB | 57 |
| **E2EE trọn chu trình** (Ephemeral X25519 + HKDF-SHA256 + Wrap/Unwrap + AES-256-GCM mã hóa & giải mã) | 1 MiB | 10,80 ms | **97,09 MB/s** | ~2,02 MiB | 67 |

### 1.3 Đánh giá hiệu quả tối ưu hóa
1. **Tận dụng tăng tốc phần cứng AES-NI / PCLMULQDQ trong thư viện chuẩn Go:**
   - Với tệp 10 MiB, tốc độ mã hóa đạt **450 MB/s** và giải mã đạt **499 MB/s** (~21–23 ms), gần như tức thời đối với người dùng cuối dù chạy trên CPU laptop tiết kiệm điện (i7-3537U).
2. **Tiết kiệm dung lượng và giảm chi phí I/O nhờ tách tệp nhị phân (`blobs/*.bin`, `inbox/*.bin`):**
   - Bản mã AES-256-GCM lưu dạng nhị phân thuần trên đĩa chỉ tăng cố định **+16 byte** (thẻ xác thực GHASH 128-bit) so với tệp gốc (cộng thêm 12 byte nonce trong siêu dữ liệu là **+28 byte**, tương đương chỉ **+0,0027%** với tệp 1 MiB và **+0,00027%** với tệp 10 MiB).
   - So với phương án lưu trực tiếp chuỗi Base64 vào tệp `db.json` (làm phình dung lượng thêm **+33,3%** và buộc phải ghi lại toàn bộ bản mã mỗi khi cập nhật siêu dữ liệu), việc tách riêng `blobs/*.bin` giúp giảm khoảng **25% dung lượng lưu trữ** và tránh hoàn toàn độ trễ đọc/ghi JSON khi hệ thống có nhiều ghi chú lớn.
3. **Cân bằng bảo mật và trải nghiệm với Argon2id (`64 MiB, t=2, p=4`):**
   - Thời gian tính toán ~177 ms (~0,18 giây) đủ nhanh để đăng ký/đăng nhập/mở khóa mượt mà, nhưng tiêu thụ cố định 64 MiB RAM mỗi lượt giúp làm chậm đáng kể các cuộc tấn công vét cạn bằng GPU/ASIC.
4. **Tránh đọc đĩa thừa khi bị từ chối quyền:**
   - Các API tải/xóa ghi chú và hộp thư E2EE đều kiểm tra quyền sở hữu, quyền người nhận và thời hạn trên siêu dữ liệu trong bộ nhớ (`GetNoteMeta`, `GetInboxMessageMeta`) trước khi đọc tệp bản mã từ đĩa, loại bỏ hoàn toàn chi phí I/O đĩa đối với các yêu cầu không hợp lệ (`403`, `404`, `410`).

---

## 2. Kết quả kiểm thử tích hợp end-to-end bằng tệp thực thi thật (`server.exe` & `client.exe`)

Ngoài bộ kiểm thử tự động trong bộ nhớ (**44/44 unit test** tại `project_02_source` và **24/24 integration test** tại `project_02_test`, tổng cộng **68/68 PASS** kể cả với cờ `-race`), nhóm đã biên dịch ra hai tệp thực thi độc lập (`bin/server.exe` và `bin/client.exe`), khởi chạy máy chủ thực tế trên cổng TCP nội bộ (`127.0.0.1:18089`) và kiểm chứng toàn bộ 8 kịch bản nghiệp vụ liên hoàn:

| Bước | Kịch bản kiểm thử thực tế qua CLI | Kết quả xác minh | Trạng thái |
|---|---|---|---|
| 0 | Kiểm tra trạng thái máy chủ (`GET /api/health`) | Phản hồi HTTP `200 OK` (`status: ok`) | Đạt |
| 1 | Đăng ký & đăng nhập hai tài khoản `alice` và `bob` (`client register`, `client login`) | Sinh cặp khóa X25519, lưu `session.json` và `<user>.key.enc` cục bộ (`0600`) | Đạt |
| 2 | `alice` tải lên tập tin bằng `client upload` | Mã hóa AES-256-GCM phía client, nhận về `note_id` | Đạt |
| 3 | Kiểm tra tính chất *Zero-Knowledge* trực tiếp trên đĩa máy chủ (`data/blobs/<note_id>.bin`) | Không tồn tại bất kỳ chuỗi bản rõ nào trong tệp bản mã | Đạt |
| 4 | `alice` liệt kê (`client list`) và tải về giải mã (`client download`) | Mã băm **SHA-256** tệp giải mã trùng khớp 100% với tệp gốc | Đạt |
| 5 | Tạo URL chia sẻ tạm thời `--expire 10m --max-views 2` và mở bằng người dùng ẩn danh (`client open`) | 2 lượt mở đầu giải mã trùng khớp SHA-256; lượt thứ 3 bị chặn với HTTP `410 SHARE_VIEW_LIMIT_REACHED` | Đạt |
| 6 | Tạo URL `--require-auth`, kiểm tra `list --shares` và thu hồi (`client revoke`) | Ẩn danh bị chặn `401 UNAUTHORIZED`; `bob` đã đăng nhập mở thành công; `list --shares` hiển thị `unlimited`; sau khi `revoke`, mở lại bị chặn `410 SHARE_REVOKED` | Đạt |
| 7 | `alice` gửi ghi chú E2EE cho `bob` (`client send --to bob`) và `bob` nhận (`client receive`) | Tệp giải mã bởi `bob` khớp 100% SHA-256 với tệp gốc; hộp thư tự xóa sau khi nhận | Đạt |
| 8 | `alice` xóa ghi chú (`client delete`) và liệt kê lại (`client list`) | Ghi chú và các liên kết chia sẻ gắn kèm bị xóa sạch (`No notes found.`) | Đạt |

Giao diện Web cũng được kiểm tra thủ công trên Chrome với `server.exe` thật (Windows, Go 1.27.1): đăng ký, đăng nhập và tải lên ghi chú thành công; mở liên kết có `max_views=1` lần đầu giải mã đúng, lần hai bị chặn 410 (`SHARE_VIEW_LIMIT_REACHED`); sau khi đăng xuất, JWT cũ bị từ chối 401.
