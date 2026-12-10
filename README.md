# nt2205-topic26 — Cryptographic Service Identity & Trust Architecture trên AWS EC2

Đồ án NT2205, Topic 26. Lab tự xây trên 3 EC2: k3s, SPIRE, Vault, OPA, Keycloak, Knative đều tự cài; không dùng dịch vụ managed của AWS cho định danh hay quản lý khóa. Trust domain: `spiffe://nt2205.lab`.

## Cấu trúc

| Thư mục | Nội dung | Giai đoạn |
|---|---|---|
| [infra/](infra/) | Terraform (state local): VPC, security group, 3 EC2 với IMDSv2 bắt buộc; `cloud-init/` | GĐ0, GĐ1 |
| [scripts/](scripts/) | `lab.sh` (bash) / `lab.ps1` (Windows): bật/tắt, ssh_config, cập nhật IP, kiểm tra GĐ0; `cluster.sh` (GĐ1); `gd2.sh` + `gd2/` (kiểm tra và đo GĐ2); `gd3.sh` + `gd3/` (image, test dương/âm GĐ3) | GĐ0–GĐ3 |
| [platform/](platform/) | Helm values (gồm `spire/`); `identities/registry.yaml` (SPIFFE ID đã chốt), `cluster-spiffe-ids.yaml` | GĐ0–GĐ2 |
| [pki/](pki/) | Root CA offline (SoftHSM2) và ký Intermediate | GĐ1 |
| [vault/](vault/) | `setup.sh`, policy HCL | GĐ1, GĐ5 |
| [keycloak/](keycloak/) | Realm export | GĐ4 |
| [services/](services/) | baseline P0, `svid-probe` (GĐ2), `trustkit` + order/payment/report-svc + gateway (GĐ3), sts | GĐ1–GĐ5 |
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

## Dựng cụm và PKI (GĐ1)

Thêm yêu cầu trên laptop: Docker (build image baseline), WSL Ubuntu với `softhsm2 opensc libengine-pkcs11-openssl` (Root CA), GNU make (`winget install ezwinports.make`, chạy từ Git Bash).

```bash
make pki-root           # Root CA offline: token SoftHSM2 + khóa P-384 + chứng chỉ Root (một lần)
make k3s                # k3s server trên cp-01, 2 agent join bằng token lấy qua SSH
make p0-image           # build image baseline P0, nạp vào containerd của wk-01
make deploy             # helm install toàn bộ thành phần (platform/)
make vault-init         # Shamir 5/3, mảnh mã hóa trên laptop, thu hồi root token
make pki-intermediate   # CSR trong Vault → Root ký → chain → openssl verify
make p0-smoke           # luồng đặt hàng baseline P0
make verify             # kiểm tra cụm, ghi docs/GD1/evidence/
make rebuild            # xóa cụm và dựng lại toàn bộ các bước trên (trừ pki-root)
```

Báo cáo GĐ1: [docs/GD1/README.md](docs/GD1/README.md).

## Identity plane (GĐ2)

Cần Vault đã unseal và `pki_int` đã có Intermediate (GĐ1).

```bash
make vault-tls      # chứng chỉ server Vault từ pki_int → listener TLS 1.3 (khởi động lại + unseal)
make vault-spire    # Vault Kubernetes auth + policy spire-upstream (chỉ ký CA của SPIRE)
make probe-image    # build identity probe, nạp vào containerd wk-01/wk-02
make spire          # helm install SPIRE Server/Agent/CSI/OIDC + ClusterSPIFFEID + probe 5 service
make gd2-verify     # SPIFFE ID từng service, chain Root→Vault→SPIRE→SVID, OIDC/JWT, Vault scope
make gd2-tests      # Track A (5 replica/2 node) + pod lạ/sai SA/sai image không nhận SVID
make gd2-measure    # Track B: thời gian cấp SVID (pod start, cold start Knative)
make gd2-rotation   # sau ≥ 1 giờ: sự kiện xoay vòng → evidence/D2_credential_lifecycle.csv
```

Báo cáo GĐ2: [docs/GD2/README.md](docs/GD2/README.md).

## Xác thực service-to-service (GĐ3)

Cần identity plane GĐ2. Image service build trên laptop (Docker); push GHCR cần `docker login ghcr.io` bằng PAT có
`write:packages`, nếu không `make images` nạp thẳng vào containerd của worker (manifest vẫn ghim theo digest).

```bash
make test           # pytest trustkit (78 test) trong image Linux python:3.12-slim / OpenSSL 3.5
make images         # build order/payment/report-svc + gateway → GHCR hoặc containerd → ghim digest (services/images.lock)
make gd3-deploy     # ClusterSPIFFEID theo digest + registry ConfigMap + services/k8s/gd3.yaml
make gd3-verify     # order→payment mTLS (Track C); order→gateway→Kourier→payment RFC 9421 (Track D)
make gd3-tests      # test âm C + D → evidence/D3_authentication.csv
make gd3-rotation   # pod sống ≥ 30 phút: SVID xoay, SSLContext nạp lại, không restart
```

Báo cáo GĐ3: [docs/GD3/README.md](docs/GD3/README.md).

## Lệnh hằng ngày

| Việc | Có make | Không có make (Windows) |
|---|---|---|
| Bật lab | `make lab-up` | `bash scripts/lab.sh up` hoặc `powershell -File scripts\lab.ps1 up` |
| Tắt lab | `make lab-down` | `bash scripts/lab.sh down` hoặc `powershell -File scripts\lab.ps1 down` |
| Trạng thái | `make lab-status` | `bash scripts/lab.sh status` |
| IP nhà/VPN đổi, mất SSH | `make lab-ip` | `bash scripts/lab.sh ip` |
| SSH | `ssh -F infra/ssh_config cp-01` (hoặc `wk-01`, `wk-02`) | như bên trái |
| Unseal Vault sau khi bật | `make unseal` | `bash vault/vault.sh unseal` |
| kubectl | — | `bash scripts/cluster.sh kubectl get pods -A` |
| Grafana / Keycloak / Vault UI | — | `bash scripts/cluster.sh forward grafana` (hoặc `keycloak`, `vault`, `prometheus`) |

Tắt lab khi không làm việc: 3 máy chạy liên tục tốn khoảng 0,37 USD/giờ (xem kế hoạch, mục chi phí).

## Bí mật

Không có bí mật nào trong repo. `.gitignore` chặn `access-key`, `*.key`, `*.pem`, `*.tfstate`, `*.tfvars`, `unseal*`, `infra/ssh_config`. Khóa Root CA và mảnh unseal Vault chỉ nằm trên laptop, không bao giờ lên AWS.
