# GĐ0 — Chuẩn bị (08/12 – 13/12/2026): báo cáo hoàn thành

Ngày thực hiện: 08/12/2026. Trạng thái: **hoàn thành**, còn 3 việc thủ công trên AWS Console (§4).

## 1. Sản phẩm đầu ra

| Sản phẩm (theo kế hoạch) | Vị trí | Trạng thái |
|---|---|---|
| Repo khung | Thư mục gốc: `infra/ pki/ services/ policies/ tests/ bench/ docs/ evidence/ platform/ vault/ keycloak/ scripts/`, [README](../../README.md), `.gitignore`, `Makefile`, [versions.lock](../../versions.lock); Git cục bộ (nhánh `master`, chưa có remote) | ✅ |
| Tài liệu Pha 5 bản EC2 | [05-architecture.md](05-architecture.md) | ✅ |
| Tài liệu Pha 7 bản EC2 | [07-crypto-design.md](07-crypto-design.md) | ✅ |
| Chốt SPIFFE ID | [identities.md](identities.md), [platform/identities/registry.yaml](../../platform/identities/registry.yaml) | ✅ |
| Chốt SR / CR | [04-requirements.md](04-requirements.md) (SR-01…SR-17), [06-crypto-req.md](06-crypto-req.md) (CR-01…CR-17) | ✅ |
| Bổ sung giả định tin cậy AWS vào Pha 1–3 | [aws-trust-addendum.md](aws-trust-addendum.md) | ✅ |
| Khung ma trận truy vết | [traceability.csv](traceability.csv): 24 dòng Threat → Invariant → SR → CR → Mechanism → Control → Test → Evidence | ✅ |
| 3 EC2 tạo bằng Terraform (state local), IMDSv2 bắt buộc | [infra/](../../infra/): `main.tf`, `variables.tf`, `outputs.tf`, `versions.tf`, `cloud-init/base.sh` | ✅ |
| Script bật/tắt | [scripts/lab.sh](../../scripts/lab.sh) (`up`, `down`, `status`, `ssh-config`, `tfvars`, `ip`, `check`), [scripts/lab.ps1](../../scripts/lab.ps1), `Makefile` | ✅ |

## 2. Hạ tầng đã tạo

`terraform apply`: 15 tài nguyên, region `ap-southeast-2`, AZ `ap-southeast-2a`.

| Tài nguyên | Giá trị |
|---|---|
| VPC | `vpc-07b008f473a3fd603`, 10.20.0.0/16; subnet public 10.20.1.0/24; IGW; default SG bị xóa rule |
| Security group `lab-nodes` | `sg-0a03fe645bf45d187` |
| cp-01 | `i-042f1e4c88067099b`, c7i-flex.large, 10.20.1.10, EBS gp3 30 GB mã hóa |
| wk-01 | `i-0a4c01c629b91e6ff`, m7i-flex.large, 10.20.1.21, EBS gp3 40 GB mã hóa |
| wk-02 | `i-0e22f4e2c09be7595`, m7i-flex.large, 10.20.1.22, EBS gp3 40 GB mã hóa |
| AMI | `ami-02929a2256f3ab695` (Ubuntu 24.04.5 LTS, bản 20261205) |
| Key pair | `nt2205-lab` (Ed25519; khóa bí mật ở `~/.ssh/nt2205-lab` trên laptop) |
| Metadata | `HttpTokens=required`, `HttpPutResponseHopLimit=1`, không IAM instance profile |

IP công khai đổi sau mỗi lần stop/start; xem bằng `bash scripts/lab.sh status`.

## 3. Điều kiện hoàn thành và bằng chứng

Điều kiện trong kế hoạch: *3 EC2 thông nhau qua security group, SSH chỉ vào được từ IP của bạn, và tài liệu Pha 5/7 bản EC2 đã commit.*

| Kiểm tra | Kết quả | Bằng chứng |
|---|---|---|
| 3 EC2 running, IMDSv2 `required`, hop limit 1 | Đạt | [evidence/gd0-check-20261208T083816Z.txt](evidence/gd0-check-20261208T083816Z.txt) §1 |
| Thông nhau trong SG: ICMP, TCP 22, TCP 6443, UDP 8472 giữa cp-01 và worker | Đạt | như trên §4 |
| SSH chỉ từ IP quản trị; 6443/8081/8200/10250 từ Internet bị chặn trên cả 3 máy | Đạt | như trên §2, §3, §5 |
| IMDSv1 không token → 401; `iam/security-credentials` → 404 | Đạt | như trên §6 |
| EBS gp3 mã hóa | Đạt | như trên §7 |
| `lab.sh down` rồi `up`: dừng 40 s, bật 38 s, IP mới, SSH lại được ngay | Đạt | [evidence/lab-cycle-20261208T084655Z.txt](evidence/lab-cycle-20261208T084655Z.txt) |
| `terraform plan` sau chu kỳ bật/tắt: không thay đổi tài nguyên (chỉ output IP) | Đạt | chạy lại `terraform -chdir=infra plan` |
| Tài liệu Pha 5/7 đã commit | Đạt | `git log` |

## 4. Việc còn lại phải làm tay (IAM user `terraform` không đủ quyền)

1. **AWS Budgets** cảnh báo 50 và 100 USD: tạo trong Billing console, hoặc cấp quyền `budgets:*` cho IAM user rồi đặt `budget_email` trong `infra/terraform.tfvars` và chạy lại `terraform apply` (resource đã viết sẵn).
2. **MFA cho tài khoản root**: bật trong IAM console (không làm được qua CLI).
3. Kiểm tra trong Billing console: credit còn lại, ngày hết hạn free plan.

Ngoài ra kế hoạch có mục "cài SoftHSM2 trên laptop". Mục này chưa làm, sẽ làm đầu GĐ1 cùng script `pki/`.

## 5. Sai khác so với kế hoạch và lý do

| Kế hoạch | Thực tế | Lý do |
|---|---|---|
| SSH 22/tcp từ **một** IP /32 | Danh sách nhiều IP /32 (`admin_cidrs`); chỉ cp-01 nhận SSH trực tiếp, wk-01/wk-02 đi qua `ProxyJump cp-01` | Laptop đi qua Cloudflare WARP, IP egress đổi theo đích và theo thời gian (đã quan sát 4 IP). Rủi ro còn lại và phương án EC2 Instance Connect Endpoint ghi ở [05-architecture.md](05-architecture.md) §3.2 |
| "Bật mã hóa EBS mặc định" (cấp tài khoản) | `encrypted = true` trên từng ổ gốc | Không đổi thiết lập cấp tài khoản/region ngoài phạm vi lab |
| `infra/main.tf`, `infra/variables.tf` | Thêm `outputs.tf`, `versions.tf`, `cloud-init/base.sh` | Tách output và provider cho dễ đọc; cloud-init GĐ0 chỉ đặt hostname, `/etc/hosts` và Amazon Time Sync (cần cho kiểm tra hạn SVID) |
| `docs/traceability.csv`, `docs/05-architecture.md`… | Đặt trong `docs/GD0/` | Theo yêu cầu "nơi ghi tài liệu: GD0" |
| Makefile | Có `Makefile`, cùng `scripts/lab.sh` và `scripts/lab.ps1` | Laptop Windows không có `make` |

Thêm so với kế hoạch: Terraform khóa default security group của VPC, đặt IP riêng cố định cho 3 node, và có resource EC2 Instance Connect Endpoint dạng tùy chọn (`enable_eice`, mặc định tắt).

## 6. Chi phí khi lab đang bật

Khoảng 0,37 USD/giờ (3 máy 0,35 USD + 3 IPv4 công khai 0,015 USD). Lưu trữ EBS 110 GB tính phí cả khi máy tắt (khoảng 10,5 USD/tháng). **Tắt lab sau mỗi buổi:** `bash scripts/lab.sh down`.

## 7. Đầu vào cho GĐ1

- `infra/cloud-init/`: thêm script cài k3s (cp-01 server; wk-01/wk-02 agent, join bằng token lấy qua SSH).
- `pki/`: SoftHSM2 + Root P-384 + ký Intermediate với `pathlen:1` và name constraints (thiết kế M1–M2 trong Pha 7).
- Pod Security Admission cho namespace `shop`, `edge`, `rogue` (cấm `hostNetwork`, SR-15).
- Taint/nodeSelector: Vault, Keycloak, STS, OPA, PostgreSQL chỉ chạy trên wk-02.
