# Bổ sung Pha 1–3: giả định tin cậy khi chạy trên AWS EC2

Pha 1 (system model), Pha 2 (asset inventory) và Pha 3 (threat model) giữ nguyên như bản đã soạn. Tài liệu này chỉ thêm phần thay đổi do chuyển từ Azure sang 3 EC2 tự quản.

## 1. Bổ sung Pha 1 — ranh giới và giả định

Chuyển lên EC2 đưa **AWS** (hypervisor Nitro, EBS, control plane EC2/VPC, tài khoản AWS và IAM) vào vùng tin cậy tính toán (TCB) của hạ tầng. Thành phần định danh và khóa của đồ án vẫn tự host, nên AWS không tham gia quyết định tin cậy nào của ứng dụng.

| Giả định | Nội dung | Hệ quả nếu sai |
|---|---|---|
| A-AWS-1 | Hypervisor và phần cứng AWS cách ly đúng giữa các khách hàng | Ngoài phạm vi; mọi khóa trong RAM có thể lộ |
| A-AWS-2 | Tài khoản AWS được bảo vệ: root có MFA, thao tác bằng IAM user riêng (`terraform`), access key chỉ trên laptop | Xem T-16 |
| A-AWS-3 | Security group được AWS thực thi đúng | Lộ cổng nội bộ ra Internet (vẫn còn mTLS/OPA bảo vệ) |
| A-AWS-4 | Amazon Time Sync cung cấp thời gian đúng | Kiểm tra hạn SVID/token sai |
| A-LAB-1 | Laptop quản trị không bị chiếm (giữ Root CA, mảnh unseal, khóa SSH, credential IAM) | Mất toàn bộ trust domain |
| A-LAB-2 | Kernel của node, SPIRE Server và Vault không bị chiếm khi chạy test AT-01…AT-15 | Kết luận test không còn hiệu lực (phân tích độ nhạy ở GĐ7) |

Thành phần **không** dùng từ AWS: KMS, Secrets Manager, IAM Roles Anywhere, EKS, IAM instance profile, Elastic IP, NAT Gateway, Systems Manager.

## 2. Bổ sung Pha 2 — tài sản mới

| Tài sản | Vị trí | Giá trị | Bảo vệ |
|---|---|---|---|
| Khóa Root CA (P-384) | SoftHSM2 trên laptop | Cao nhất: ký mọi Intermediate | Không xuất được, PIN, ngoại tuyến, không lên AWS |
| Khóa Vault PKI Intermediate | Storage Vault trên EBS wk-02 | Ký CA của SPIRE | Barrier encryption, name constraints |
| Khóa CA của SPIRE | RAM SPIRE Server (cp-01) | Ký mọi SVID trong 24 giờ | `KeyManager "memory"`, TTL 24h |
| `payments-kek`, `sts-signing`, `audit-anchor` | Vault Transit | KEK dữ liệu thanh toán; ký token ủy quyền; neo audit | Không xuất được; policy theo SPIFFE ID |
| Mảnh unseal Vault (5, ngưỡng 3) | Laptop | Mở storage Vault | Ngoài AWS, mỗi mảnh một file mã hóa riêng |
| Credential IAM `terraform` | `~/.aws/credentials` trên laptop | Toàn quyền hạ tầng EC2/VPC | Chỉ trên laptop, `.gitignore` chặn file `access-key` |
| Terraform state | `infra/terraform.tfstate` trên laptop | Chỉ ID/IP hạ tầng, không chứa bí mật | Ngoài Git |
| Khóa SSH `nt2205-lab` | `~/.ssh/` trên laptop | Truy cập shell 3 node | Ed25519, không vào repo |
| Snapshot EBS | AWS | Bản sao datastore SPIRE (entry, không có khóa CA), storage Vault (đã mã hóa), DB | Mã hóa EBS + barrier Vault + envelope |
| Instance identity document | IMDS của từng EC2 | Chứng minh "đây là EC2 X của tài khoản Y" (dùng cho `aws_iid` nếu so sánh) | IMDSv2, hop limit 1 |

Phụ thuộc dây chuyền: lộ laptop → lộ Root + unseal → lộ mọi thứ. Lộ Vault (khi đang unseal) → lộ KEK, khóa STS, khả năng ký CA SPIRE mới. Lộ tài khoản AWS **khi Vault đang sealed** → chỉ lộ dữ liệu đã mã hóa và cấu hình.

## 3. Bổ sung Pha 3 — mối đe dọa mới

| ID | Mối đe dọa | Năng lực | Kịch bản | Giảm thiểu | Kiểm thử |
|---|---|---|---|---|---|
| T-15 | Pod lạm dụng metadata service | Chạy pod trong cụm | Pod `rogue` gọi `169.254.169.254` để lấy credential IAM hoặc instance identity document rồi mạo danh node (vd. với node attestor `aws_iid`) | IMDSv2 bắt buộc, hop limit 1; không instance profile; cấm `hostNetwork` ở namespace ứng dụng | AT-15; gd0-check §6 |
| T-16a | Chiếm tài khoản AWS | Có credential IAM | Dừng/xóa máy, đổi security group, gắn ổ vào máy khác | MFA root, IAM user riêng, Budgets cảnh báo; Root CA và unseal ngoài AWS | Ngoài phạm vi kiểm thử tự động; phân tích ở GĐ7 |
| T-16b | Đọc snapshot EBS | Quyền `ec2:CreateSnapshot` / chia sẻ snapshot | Đọc datastore SPIRE, storage Vault, dữ liệu PostgreSQL | Storage Vault mã hóa barrier; dữ liệu thanh toán theo envelope (KEK trong Vault); khóa CA SPIRE chỉ trong RAM | Kiểm tra thủ công: grep khóa trên ổ (GĐ5) |
| T-16c | Đọc RAM qua dump bộ nhớ khi máy chạy | Quyền hypervisor/AWS | Lấy khóa trong RAM | Ngoài phạm vi (A-AWS-1) | — |
| T-17 | Lộ khóa Root/Intermediate/unseal | Chiếm laptop hoặc Vault | Ký Intermediate/SVID giả | Root ngoại tuyến trong SoftHSM2, name constraints, Shamir 3/5 | AT-03 (CA lạ bị từ chối) |

So sánh mô hình đe dọa thay thế (yêu cầu cao học): nếu chuyển node attestation sang `aws_iid`, AWS trở thành nguồn bằng chứng danh tính node, nên T-15 nặng hơn (lộ IID của máy = mạo danh node). Đó là lý do cấu hình chính giữ `k8s_psat`.
