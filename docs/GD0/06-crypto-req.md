# Pha 6 — Cryptographic Requirements (CR) chốt để hiện thực

Bản chốt ở GĐ0. Tài liệu chỉ nêu **tính chất mật mã phải đạt**; thuật toán và tham số cụ thể nằm ở Pha 7 ([07-crypto-design.md](07-crypto-design.md)). SR tương ứng ở [04-requirements.md](04-requirements.md).

**Mức an toàn mục tiêu:** tối thiểu 128 bit an toàn cổ điển cho mọi khóa vận hành; trust anchor dài hạn (Root CA, 10 năm) ở mức 192 bit. Không tuyên bố an toàn hậu lượng tử, trừ ở lớp transport nếu Track J được đo (CR-17).

## 1. Danh sách CR

| CR | Tính chất mật mã yêu cầu | Khái niệm hình thức / ràng buộc | SR | Mức |
|---|---|---|---|---|
| **CR-01** | Kênh S2S có xác thực thực thể hai chiều, trao đổi khóa xác thực có forward secrecy, và bảo vệ bản ghi bằng mã hóa xác thực. | Authenticated key exchange (AKE) có PFS; bản ghi IND-CCA + INT-CTXT (AEAD); chỉ TLS 1.3, không hạ cấp | SR-01, SR-04 | M |
| **CR-02** | Xác minh chứng chỉ peer: đường dẫn chứng chỉ về đúng trust bundle của `nt2205.lab` (không dùng kho CA hệ thống), thời hạn, đúng một URI SAN và khớp chính xác SPIFFE ID mong đợi. | Ràng buộc danh tính–khóa (identity binding); từ chối trước khi xử lý dữ liệu ứng dụng | SR-04 | M |
| **CR-03** | Credential workload do authority ký với chữ ký không thể giả mạo; khóa bí mật của SVID sinh tại node/workload và không rời node; khóa ký của authority tách theo tầng (Root → Intermediate → SPIRE CA). | EUF-CMA cho chữ ký; key separation theo tầng; ≥ 128 bit | SR-02, SR-03, SR-14 | M |
| **CR-04** | Thời hạn hiệu lực được nhúng trong credential và bị kiểm tra; độ lệch đồng hồ được giới hạn. | `notAfter` / `exp` bắt buộc; dung sai lệch đồng hồ ≤ 30 s; đồng bộ thời gian tin cậy | SR-03, SR-12 | M |
| **CR-05** | Token (JWT-SVID, token người dùng, token ủy quyền) được kiểm tra: chữ ký theo danh sách thuật toán cho phép, `iss`, `aud` khớp chính xác bên nhận, `exp`/`iat`, `kid` lấy từ JWKS tin cậy; từ chối `alg=none` và thuật toán đối xứng. | EUF-CMA; chống nhầm lẫn thuật toán (algorithm confusion); audience restriction | SR-05, SR-09 | M |
| **CR-06** | Request lớp ứng dụng mang chữ ký số bằng khóa gắn với danh tính bên gọi, phủ các thành phần quan trọng của request, kèm tham số tươi (thời điểm tạo, nonce) để chống phát lại. | Proof of possession; EUF-CMA; freshness (nonce ≥ 128 bit, cửa sổ thời gian ≤ 60 s, bộ nhớ nonce) | SR-05, SR-06 | M |
| **CR-07** | Body request được gắn với chữ ký qua giá trị băm chống va chạm. | Collision resistance (SHA-256) | SR-06 | M |
| **CR-08** | Token ủy quyền được ký bởi khóa của STS không xuất được, có `sub`≠`act`, `aud` đơn, `scope` thu hẹp, `exp` ngắn, `jti` duy nhất và `cnf` gắn với khóa của actor; bên nhận kiểm tra `cnf` khớp credential dùng ở kênh. | EUF-CMA; sender-constrained token (RFC 8705 `x5t#S256`); không khuếch đại quyền | SR-09 | M |
| **CR-09** | Dữ liệu lưu trữ được mã hóa xác thực với dữ liệu liên kết (AAD) gắn ngữ cảnh bản ghi; DEK riêng cho mỗi bản ghi, được bọc bằng KEK chỉ dùng được qua dịch vụ khóa theo danh tính; nonce không bao giờ lặp với cùng khóa. | AEAD (IND-CCA + INT-CTXT); key wrapping; giới hạn số thông điệp/khóa; nonce-uniqueness | SR-10 | M |
| **CR-10** | Tách khóa theo mục đích và theo service: mỗi khóa chỉ một mục đích (TLS, ký JWT, ký token ủy quyền, KEK, neo audit) và không dùng chung giữa các service. | Key separation | SR-08, SR-10 | M |
| **CR-11** | Xoay vòng khóa có thời gian chồng lấp: SVID mới được cấp trước khi cái cũ hết hạn; trust bundle chứa cả CA cũ và mới trong giai đoạn chuyển; KEK có version, giải mã được version cũ, hỗ trợ rewrap mà không lộ DEK cho ứng dụng. | Crypto-period có giới hạn; key versioning | SR-11 | M |
| **CR-12** | Log audit có tính chống sửa: mỗi bản ghi gắn vào chuỗi băm, định kỳ điểm neo được ký bằng khóa riêng không xuất được. | Collision/second-preimage resistance; EUF-CMA cho điểm neo; phát hiện sửa/xóa/chèn | SR-13 | M |
| **CR-13** | Root CA: khóa sinh và giữ trong token PKCS#11, không xuất được, ngoại tuyến; chứng chỉ Intermediate mang `pathLenConstraint` và name constraints giới hạn URI `nt2205.lab`. | 192 bit cho Root; giới hạn phạm vi ký | SR-14 | M |
| **CR-14** | Mọi khóa, nonce, `jti`, DEK sinh từ CSPRNG của hệ điều hành; không tự viết primitive. | Randomness từ `os.urandom`/`secrets`/thư viện `cryptography` | Tất cả | M |
| **CR-15** | Khóa gốc của Vault chia bí mật ngưỡng 3/5; dưới ngưỡng không khôi phục được thông tin nào. | Shamir secret sharing (an toàn thông tin) | SR-14 | M |
| **CR-16** | (O) Trust bundle của trust domain ngoài được pin tường minh; ánh xạ ID ngoại → quyền được khai báo. | Identity binding liên miền | SR-16 | O |
| **CR-17** | (O) Trao đổi khóa lai cổ điển + ML-KEM ở gateway; an toàn nếu ít nhất một thành phần an toàn. | Hybrid KEM (X25519 + ML-KEM-768, FIPS 203) | SR-17 | O |

## 2. Ánh xạ SR → CR

| SR | CR |
|---|---|
| SR-01 | CR-01 |
| SR-02 | CR-03 |
| SR-03 | CR-03, CR-04 |
| SR-04 | CR-01, CR-02 |
| SR-05 | CR-05, CR-06 |
| SR-06 | CR-06, CR-07 |
| SR-07 | (không phải yêu cầu mật mã: PDP/PEP; dựa trên danh tính đã xác thực bởi CR-01/CR-02/CR-05) |
| SR-08 | CR-10 |
| SR-09 | CR-05, CR-08 |
| SR-10 | CR-09, CR-10 |
| SR-11 | CR-11 |
| SR-12 | CR-04 (thu hồi dựa trên TTL, không dùng CRL/OCSP) |
| SR-13 | CR-12 |
| SR-14 | CR-03, CR-13, CR-15 |
| SR-15 | (không phải yêu cầu mật mã: cấu hình IMDSv2/không instance profile/Pod Security) |
| SR-16 | CR-16 |
| SR-17 | CR-17 |

## 3. Ràng buộc vận hành

- **Hiệu năng:** handshake mTLS + kiểm tra JWT + OPA phải giữ p95 trong mức đo được so với P0; đo ở GĐ6, không đặt ngưỡng cứng trước.
- **Tương thích:** SPIRE hỗ trợ khóa SVID `ec-p256`, `ec-p384`, `rsa-2048`, `rsa-4096` (không có Ed25519); thư viện `ssl` của Python không có callback kiểm tra chứng chỉ trong lúc bắt tay, nên kiểm tra SPIFFE ID diễn ra ngay sau bắt tay và trước khi đọc/ghi dữ liệu ứng dụng.
- **Thời gian:** đồng hồ các node đồng bộ qua Amazon Time Sync Service (`169.254.169.123`, cấu hình trong cloud-init GĐ0).
