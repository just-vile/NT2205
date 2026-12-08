# nt2205-topic26 — Cryptographic Service Identity & Trust Architecture trên AWS EC2

Đồ án NT2205, Topic 26. Lab tự xây trên 3 EC2: k3s, SPIRE, Vault, OPA, Keycloak, Knative đều tự cài; không dùng dịch vụ managed của AWS cho định danh hay quản lý khóa. Trust domain: `spiffe://nt2205.lab`.

## Cấu trúc

| Thư mục | Nội dung | Giai đoạn |
|---|---|---|
| [infra/](infra/) | Terraform (state local): VPC, security group, 3 EC2 với IMDSv2 bắt buộc; `cloud-init/` | GĐ0, GĐ1 |
| [scripts/](scripts/) | `lab.sh` (bash) / `lab.ps1` (Windows): bật/tắt, ssh_config, cập nhật IP, kiểm tra GĐ0 | GĐ0 |
| [platform/](platform/) | Helm values; `identities/registry.yaml` (SPIFFE ID đã chốt), `ClusterSPIFFEID` | GĐ0–GĐ2 |
| [pki/](pki/) | Root CA offline (SoftHSM2) và ký Intermediate | GĐ1 |
| [vault/](vault/) | `setup.sh`, policy HCL | GĐ1, GĐ5 |
| [keycloak/](keycloak/) | Realm export | GĐ4 |
| [services/](services/) | `trustkit`, order/payment/report-svc, sts, gateway, baseline P0 | GĐ1–GĐ5 |
| [policies/](policies/) | Rego + `opa test` | GĐ4 |
| [tests/](tests/) | pytest AT-01 … AT-15 | GĐ2–GĐ6 |
| [bench/](bench/) | k6 | GĐ6 |
| [evidence/](evidence/) | CSV D1–D9 | GĐ2–GĐ7 |
| [docs/](docs/) | Tài liệu theo giai đoạn; [docs/GD0/](docs/GD0/) là bản GĐ0 | Mọi GĐ |

## Dựng lại hạ tầng (GĐ0)

Yêu cầu trên laptop: Terraform ≥ 1.6, AWS CLI v2 đã cấu hình (IAM user riêng, region `ap-southeast-2`), Git Bash hoặc bash.

```bash
ssh-keygen -t ed25519 -N "" -C nt2205-lab -f ~/.ssh/nt2205-lab   # khóa SSH riêng của lab, không vào repo
bash scripts/lab.sh tfvars        # sinh infra/terraform.tfvars với IP công khai hiện tại (/32)
terraform -chdir=infra init
terraform -chdir=infra plan -out=tfplan
terraform -chdir=infra apply tfplan
bash scripts/lab.sh ssh-config    # sinh infra/ssh_config (cp-01 là jump host)
bash scripts/lab.sh check         # kiểm tra điều kiện hoàn thành GĐ0, ghi docs/GD0/evidence/
```

## Lệnh hằng ngày

| Việc | Có make | Không có make (Windows) |
|---|---|---|
| Bật lab | `make lab-up` | `bash scripts/lab.sh up` hoặc `powershell -File scripts\lab.ps1 up` |
| Tắt lab | `make lab-down` | `bash scripts/lab.sh down` hoặc `powershell -File scripts\lab.ps1 down` |
| Trạng thái | `make lab-status` | `bash scripts/lab.sh status` |
| IP nhà/VPN đổi, mất SSH | `make lab-ip` | `bash scripts/lab.sh ip` |
| SSH | `ssh -F infra/ssh_config cp-01` (hoặc `wk-01`, `wk-02`) | như bên trái |

Tắt lab khi không làm việc: 3 máy chạy liên tục tốn khoảng 0,35 USD/giờ (xem kế hoạch, mục chi phí).

## Bí mật

Không có bí mật nào trong repo. `.gitignore` chặn `access-key`, `*.key`, `*.pem`, `*.tfstate`, `*.tfvars`, `unseal*`, `infra/ssh_config`. Khóa Root CA và mảnh unseal Vault chỉ nằm trên laptop, không bao giờ lên AWS.
