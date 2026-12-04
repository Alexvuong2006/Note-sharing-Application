# So sánh các chế độ hoạt động của AES & Lý do chọn AES-256-GCM (M1)

> **Tài liệu kỹ thuật phục vụ thiết kế & báo cáo – Nhóm 10 (Lâm Duy Minh – 24120091)**

## 1. Bảng so sánh các chế độ hoạt động (Modes of Operation) của AES

| Tiêu chí | ECB | CBC | CTR | GCM (AEAD) |
|---|---|---|---|---|
| **Bảo mật ngữ nghĩa (IND-CPA)** | ❌ Không (2 khối rõ giống nhau → 2 khối mã giống nhau, lộ cấu trúc dữ liệu) | ✅ Có (với IV ngẫu nhiên, không đoán trước được) | ✅ Có (với Nonce duy nhất) | ✅ Có (với Nonce duy nhất) |
| **Toàn vẹn & Xác thực (Integrity/Auth)** | ❌ Không | ❌ Không (phải ghép thêm HMAC theo hướng Encrypt-then-MAC) | ❌ Không (dễ bị tấn công lật bit – bit-flipping) | ✅ **Có sẵn** (thẻ xác thực GHASH 128-bit) |
| **Hỗ trợ dữ liệu liên kết (AAD)** | ❌ Không | ❌ Không | ❌ Không | ✅ **Có** (ràng buộc metadata như `note_id`, `message_id`) |
| **Cần Padding** | ✅ Có (PKCS#7) | ✅ Có (dễ dính *Padding Oracle Attack* nếu không xác thực) | ❌ Không (stream cipher mode) | ❌ Không |
| **Song song hóa** | Mã hóa & giải mã | Chỉ giải mã (mã hóa tuần tự) | Mã hóa & giải mã | Mã hóa & giải mã (CTR + GHASH) |
| **Rủi ro tái sử dụng IV/Nonce** | Không có IV | Lộ sự trùng lặp khối đầu | **Nghiêm trọng**: lộ XOR của hai bản rõ | **Rất nghiêm trọng**: lộ XOR bản rõ và lộ khóa xác thực GHASH ($H$) |
| **Hỗ trợ tăng tốc phần cứng** | AES-NI | AES-NI | AES-NI | AES-NI + PCLMULQDQ (nhanh, constant-time trong stdlib Go) |

---

## 2. Lý do lựa chọn AES-256-GCM cho Note-Sharing Application

1. **Đảm bảo đồng thời Bảo mật (Confidentiality) và Toàn vẹn (Integrity/Authenticity):**
   - Trong mô hình *Zero-Knowledge Server*, máy chủ lưu trữ không được tin tưởng hoàn toàn. Nếu dùng CBC hoặc CTR thuần, máy chủ (hoặc kẻ tấn công trung gian) có thể sửa đổi từng byte bản mã mà máy khách không hay biết.
   - **AES-256-GCM** là chế độ **AEAD** (*Authenticated Encryption with Associated Data*): bất kỳ thay đổi 1 bit nào trên `ciphertext`, `nonce`, `AAD` hoặc `tag` đều khiến phép giải mã (`gcm.Open`) trả về lỗi xác thực ngay lập tức.

2. **Chống tráo đổi bản mã giữa các ghi chú nhờ AAD:**
   - Khi mã hóa ghi chú, máy khách gắn `AAD = "noteshare:note:v1:" + note_id` (và `AAD = "noteshare:keywrap:v1:" + note_id` khi bọc khóa).
   - Nhờ đó, máy chủ không thể lấy bản mã của ghi chú A gán vào bản ghi của ghi chú B mà qua mặt được kiểm tra xác thực của máy khách.

3. **Không cần Padding và hiệu năng cao trên tập tin bất kỳ:**
   - Ứng dụng hỗ trợ mọi loại tập tin (`.txt`, `.pdf`, `.docx`, ảnh, nhị phân…) lên tới 20 MiB. AES-GCM hoạt động như mã dòng nên không tốn chi phí padding, loại bỏ hoàn toàn lớp lỗ hổng *Padding Oracle*, đồng thời cho thông lượng rất cao nhờ tận dụng lệnh phần cứng AES-NI và PCLMULQDQ trong thư viện chuẩn Go (`crypto/aes`, `crypto/cipher`).

4. **Kiểm soát chặt rủi ro trùng Nonce:**
   - Mỗi ghi chú sinh một khóa **256-bit ngẫu nhiên riêng (`note_key`)** từ `crypto/rand`, kết hợp **nonce 96-bit (12 byte) ngẫu nhiên** cho mỗi lần mã hóa.
   - Vì mỗi `note_key` chỉ dùng để mã hóa đúng một ghi chú, xác suất trùng `(key, nonce)` về mặt thực tế bằng 0. Với `master_key` khi bọc khóa (`WrapKey`), mỗi lần bọc sinh nonce 96-bit mới độc lập, phù hợp với số lượng ghi chú của một người dùng (ngưỡng an toàn NIST SP 800-38D cho nonce ngẫu nhiên 96-bit là $\le 2^{32}$ lần gọi trên cùng một khóa).

5. **An toàn triển khai nhờ thư viện chuẩn Go:**
   - Thư viện `crypto/aes` và `crypto/cipher` của Go cài đặt hằng thời gian (*constant-time*), đã qua kiểm toán độc lập và không phụ thuộc CGO, đảm bảo biên dịch sạch trên Windows/Linux/macOS.
