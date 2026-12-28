# Giới thiệu đồ án Topic 26

*Kiến trúc định danh mật mã và thiết lập tin cậy cho dịch vụ Serverless và Cloud-Native — dành cho người mới tìm hiểu*

Đây là đồ án môn Mật mã học (NT2205, Topic 26, cao học). Đồ án xây một hệ thống nhỏ để chứng minh rằng **các dịch vụ phần mềm có thể tin nhau nhờ danh tính mật mã, thay vì tin theo địa chỉ IP hoặc mật khẩu dùng chung**.

## 1. Vấn đề cần giải quyết

Ứng dụng hiện đại thường chia thành nhiều dịch vụ nhỏ (microservice/serverless) gọi lẫn nhau. Mỗi dịch vụ chạy thành nhiều bản sao. Các bản sao này sinh ra rồi biến mất sau vài giây, nên IP và máy chủ đổi liên tục.

Cách bảo mật cũ, trong đồ án gọi là **baseline P0**, có hai kiểu:
- **Tin theo IP:** "ai ở trong mạng nội bộ thì là người nhà". Hễ một máy trong mạng bị chiếm là kẻ tấn công gọi được mọi thứ.
- **API key tĩnh dùng chung:** lộ một key là lộ quyền của mọi dịch vụ.

Câu hỏi của đồ án: một bản sao sống vài giây **chứng minh** nó là dịch vụ nào bằng cách nào? Sau khi chứng minh được, danh tính đó dùng thế nào để xác thực, phân quyền và truy cập khóa hay cơ sở dữ liệu?

## 2. Ví dụ minh họa

Có thể hình dung như một tòa nhà văn phòng:
- **Cách cũ:** ai đứng trong sảnh cũng được vào mọi phòng, hoặc cả công ty dùng chung một chìa khóa.
- **Cách mới:** mỗi nhân viên được cấp **thẻ từ có ảnh, chỉ dùng được 1 giờ**. Thẻ chỉ được cấp sau khi kiểm tra giấy tờ. Mỗi cửa hỏi thêm bảo vệ: "người này có được vào phòng này không?". Mọi lượt ra vào đều được ghi sổ và không ai sửa được sổ.

## 3. Hệ thống được xây

Ứng dụng mẫu là một hệ thống **đặt hàng** gồm 5 dịch vụ:

| Dịch vụ | Vai trò |
|---|---|
| `order-svc` | Nhận đơn hàng |
| `payment-svc` | Thanh toán, chạy dạng serverless (Knative) |
| `report-svc` | Dịch vụ không có quyền, dùng làm đối chứng |
| `sts` | Đổi token khi một dịch vụ hành động thay người dùng |
| `gateway` | Cổng trung gian |

Toàn bộ chạy trên **3 máy ảo AWS EC2** (cụm Kubernetes k3s). Mọi thành phần đều tự cài, không dùng dịch vụ quản lý khóa hay định danh có sẵn của AWS.

## 4. Chuỗi tin cậy

1. **Root CA**: khóa gốc ECDSA P-384 cất ngoại tuyến trên laptop, trong SoftHSM2 (phần mềm giả lập thiết bị giữ khóa).
2. Root CA ký cho **Vault** (kho khóa/secret), Vault lại ký cho **SPIRE**.
3. **SPIRE** kiểm tra từng bản sao (đúng namespace, đúng service account, đúng image) rồi cấp "thẻ căn cước" **SPIFFE**: chứng chỉ X.509 hạn 1 giờ và token JWT hạn 5 phút.

## 5. Các cơ chế bảo mật dùng danh tính đó

- **mTLS (TLS 1.3):** hai dịch vụ xác thực lẫn nhau bằng chứng chỉ. Có thêm trao đổi khóa lai hậu lượng tử `X25519MLKEM768`, chống được máy tính lượng tử trong tương lai.
- **Chữ ký HTTP (RFC 9421) + JWT:** giữ được danh tính khi request đi qua proxy.
- **OPA:** bộ máy chính sách quyết định ai được làm gì. Đã xác thực vẫn chưa chắc được phép.
- **Ủy quyền (RFC 8693):** phân biệt "dịch vụ tự làm" với "dịch vụ làm thay người dùng", đồng thời thu hẹp quyền và cho hết hạn sau 120 giây.
- **Mã hóa phong bì AES-256-GCM:** khóa chính (KEK) nằm trong Vault, mỗi dịch vụ chỉ dùng được khóa của mình.
- **Mật khẩu cơ sở dữ liệu động:** cấp tạm, tự hết hạn, không còn mật khẩu cố định.
- **Nhật ký kiểm toán chuỗi băm:** ký Ed25519 nên không sửa lén được.

## 6. Kết quả đánh giá

Đồ án chạy **15 kịch bản tấn công (AT-01…AT-15)** trên cả hệ thống cũ lẫn hệ thống mới:

| Chỉ số | Kết quả |
|---|---|
| Hệ thống cũ P0 | **12/15** kịch bản tấn công thành công |
| Hệ thống mới | Chặn **98/98** ca tấn công |
| Yêu cầu an toàn bắt buộc | **14/15** được kiểm chứng đầy đủ; yêu cầu còn lại (SR-11) kiểm chứng một phần |

Chi phí hiệu năng (độ trễ thêm ở p50):

| Cơ chế | Chi phí thêm |
|---|---|
| mTLS | khoảng 0,4 ms |
| mTLS + JWT + OPA | khoảng 5,7 ms |
| Luồng ủy quyền đầy đủ | khoảng 16,5 ms |
| Serverless khởi động nguội (cold start) | khoảng 4,5 s |

## 7. Tiến độ

Đồ án chia thành các giai đoạn GĐ0 → GĐ8:
- **GĐ0–GĐ7 đã xong:** hạ tầng, PKI, định danh, xác thực, phân quyền, khóa, tấn công thử, đánh giá.
- **GĐ8:** bộ demo, video và slide. Demo kit và runbook đã có; video và slide chưa làm.

## 8. Nên đọc gì tiếp

Nên đọc theo thứ tự:
1. [docs/thuat-ngu.md](thuat-ngu.md): bảng thuật ngữ, tra khi gặp từ lạ.
2. [README.md](../README.md): tổng quan và cách dựng lại hệ thống.
3. [docs/GD7/report.md](GD7/report.md): báo cáo cuối gồm 12 mục.
4. [docs/GD7/10-evaluation.md](GD7/10-evaluation.md): phần đánh giá.
