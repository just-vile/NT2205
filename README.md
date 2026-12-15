# nt2205-topic26 — Cryptographic Service Identity & Trust Architecture trên AWS EC2

Đồ án NT2205, Topic 26. Lab tự xây trên 3 EC2: k3s, SPIRE, Vault, OPA, Keycloak, Knative đều tự cài; không dùng dịch vụ managed của AWS cho định danh hay quản lý khóa. Trust domain: `spiffe://nt2205.lab`.

## Cấu trúc

| Thư mục | Nội dung | Giai đoạn |
|---|---|---|
| [infra/](infra/) | Terraform (state local): VPC, security group, 3 EC2 với IMDSv2 bắt buộc; `cloud-init/` | GĐ0, GĐ1 |
| [scripts/](scripts/) | `lab.sh` (bash) / `lab.ps1` (Windows): bật/tắt, ssh_config, cập nhật IP, kiểm tra GĐ0; `cluster.sh` (GĐ1); `gd2.sh` + `gd2/` (kiểm tra và đo GĐ2); `gd3.sh` + `gd3/` (image, test dương/âm GĐ3); `gd4.sh` + `gd4/` (test phân quyền/ủy quyền, D4/D5); `gd5.sh` + `gd5/` (test khóa/secret/audit, D6, dashboard); `gd6.sh` + `gd6/` (bộ tấn công, diễn tập thu hồi, benchmark); `gd7.sh` + `gd7/` (kiểm ma trận truy vết, D1, Track J) | GĐ0–GĐ7 |
| [platform/](platform/) | Helm values (gồm `spire/`); `identities/registry.yaml` (SPIFFE ID đã chốt), `cluster-spiffe-ids.yaml`; `postgres/shop.sql` (CSDL shop, nhóm quyền); `observability/dashboards/` (Grafana) | GĐ0–GĐ5 |
| [pki/](pki/) | Root CA offline (SoftHSM2) và ký Intermediate | GĐ1 |
| [vault/](vault/) | `vault.sh`, `setup.sh` (JWT auth bằng JWT-SVID, Transit `sts-signing`/`payments-kek`/`audit-anchor-*`, Database engine), policy HCL | GĐ1, GĐ4, GĐ5 |
| [keycloak/](keycloak/) | Realm nt2205 (JSON nạp + JSON export đã làm sạch) | GĐ4 |
| [services/](services/) | baseline P0, `svid-probe` (GĐ2), `trustkit` + order/payment/report-svc + gateway (GĐ3), PEP + sts RFC 8693 (GĐ4), envelope AES-256-GCM, credential DB động, audit có chuỗi băm (GĐ5) | GĐ1–GĐ5 |
| [policies/](policies/) | Rego có version + `opa test` + manifest | GĐ4 |
| [tests/](tests/) | pytest AT-01 … AT-15 trên cụm thật → `evidence/D7_attacks.csv` | GĐ6 |
| [bench/](bench/) | k6: P0 / mTLS / mTLS+JWT+OPA / đầy đủ+ủy quyền, cold start Knative → `evidence/D8_perf.csv` + biểu đồ | GĐ6 |
| [evidence/](evidence/) | CSV D1–D9 | GĐ2–GĐ7 |
| [docs/](docs/) | Tài liệu theo giai đoạn; [docs/GD0/](docs/GD0/) là bản GĐ0; **báo cáo cuối** [docs/GD7/report.md](docs/GD7/report.md), đánh giá [docs/GD7/10-evaluation.md](docs/GD7/10-evaluation.md), ma trận truy vết [docs/GD7/traceability.csv](docs/GD7/traceability.csv) | Mọi GĐ |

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

## Phân quyền và ủy quyền (GĐ4)

Cần GĐ3. OPA (Rego có version) quyết định ai gọi được gì; PEP trong trustkit fail-closed; sts đổi token Keycloak lấy
token ủy quyền RFC 8693 (ES256 ký bằng Vault Transit, TTL 2 phút, gắn chứng chỉ bên gọi).

```bash
make test             # opa test + opa check --strict + manifest policy + pytest trustkit (225 sau GĐ5)
make gd4-platform     # Vault Transit/JWT auth, chứng chỉ pki_int OPA/Keycloak/gateway, OPA + policy, Keycloak realm
make images && make gd4-deploy   # 5 service (thêm sts), image ghim digest
make gd4-verify       # user → gateway(:9443) → order-svc → sts → payment-svc, 2 đường
make gd4-tests        # AT-08 authenticated-but-unauthorized, AT-10, AT-11 → evidence/D4_authz.csv, D5_delegation.csv
make gd4-failclosed   # AT-09: OPA 0 pod / bị chặn mạng → mọi request bị từ chối
make realm-export     # realm đang chạy → keycloak/realm-nt2205.export.json (đã làm sạch)
```

Báo cáo GĐ4: [docs/GD4/README.md](docs/GD4/README.md).

## Khóa, secret và audit (GĐ5)

Cần GĐ4. Service đăng nhập Vault bằng JWT-SVID; payment-svc mã hóa envelope AES-256-GCM (DEK theo bản ghi, KEK
`payments-kek` trong Transit, không rời Vault); mỗi service dùng user PostgreSQL động 15 phút; log JSON có chuỗi băm
SHA-256 + điểm neo Ed25519 (Transit) đẩy về Loki; dashboard Grafana `nt2205-gd5`.

```bash
make gd5-platform     # cert PostgreSQL, CSDL shop + vault_admin, vault/setup.sh, Loki/Alloy/Grafana + dashboard
make images && make gd5-deploy
make gd5-verify       # luồng dương: wrap/unwrap, DB chỉ có ciphertext
make gd5-tests        # AT-12: report-svc (và mọi service khác) không dùng được payments-kek
make gd5-tamper       # AT-12b: sửa/hoán đổi ciphertext, wDEK, tenant trong DB
make gd5-dbcreds      # thu hồi lease DB → user bị DROP, service tự xin credential mới
make rotate-kek       # xoay KEK → Job rewrap → retire phiên bản cũ
make gd5-audit        # kiểm chuỗi băm + điểm neo từ Loki, đối chiếu Vault audit, thử sửa log
make gd5-secrets      # AT-14: gitleaks repo/lịch sử/image + kiểm kê Secret trong cụm
make gd5-disk gd5-dashboard gd5-report   # CHK-EBS, 19 panel qua Grafana API, evidence/D6_key_use.csv
```

Báo cáo GĐ5: [docs/GD5/README.md](docs/GD5/README.md).

## Kiểm thử đối kháng (GĐ6)

Cần GĐ5 và cụm đang chạy. Bộ tấn công AT-01 … AT-15 được tự động hóa bằng pytest, chạy cả trên P0 lẫn kiến trúc mới. Có thêm các diễn tập: xoay vòng, thu hồi (đo revocation-to-deny), SPIRE Server ngừng. Benchmark k6 đo bốn cấu hình theo kế hoạch, cộng cold start Knative.

```bash
make gd6-attacks      # ≈ 45 phút → evidence/D7_attacks.csv (expected/actual) + docs/GD6/evidence/summary-attacks-*.txt
make gd6-bench        # k6 3 lần × 5 cấu hình × 60 s ở 20 req/s
make gd6-cold         # cold start Knative có / không SVID, 8 lần mỗi biến thể
make gd6-report       # evidence/D8_perf.csv + biểu đồ p50/p95/p99, cold start, dòng thời gian AT-13
make gd6-down         # dọn pod/ksvc/namespace của benchmark
```

Báo cáo GĐ6: [docs/GD6/README.md](docs/GD6/README.md).

## Đánh giá (GĐ7)

Không cần bật lab. Ma trận truy vết có checker tự động: checker đếm lại D7, kiểm mọi file bằng chứng, kiểm phủ T/SR/CR/M/I và suy trạng thái SR. Track J (rút gọn) cần Docker cục bộ.

```bash
make gd7-trace        # docs/GD7/traceability.csv + sr-status.csv ↔ evidence/ (+ CHK-NOIP) → docs/GD7/evidence/trace-check.txt
make gd7-pqc gd7-d9   # bắt tay TLS 1.3 trustkit: X25519 / P-256 / X25519MLKEM768… → evidence/D9_pqc.csv
make gd7-d1           # evidence/D1_service_ontology.csv
make gd7              # tất cả
```

Báo cáo cuối (12 mục theo guideline): [docs/GD7/report.md](docs/GD7/report.md). Báo cáo GĐ7: [docs/GD7/README.md](docs/GD7/README.md).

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
| Grafana / Keycloak / Vault UI | — | `bash scripts/cluster.sh forward grafana` (hoặc `keycloak` → https://localhost:8443, `vault`, `prometheus`) |

Tắt lab khi không làm việc: 3 máy chạy liên tục tốn khoảng 0,37 USD/giờ (xem kế hoạch, mục chi phí).

## Bí mật

Không có bí mật nào trong repo (realm Keycloak chỉ có placeholder `${NT2205_PW_*}`; mật khẩu user demo nằm ở Secret `security/keycloak-users`). `.gitignore` chặn `access-key`, `*.key`, `*.pem`, `*.tfstate`, `*.tfvars`, `unseal*`, `infra/ssh_config`. Khóa Root CA và mảnh unseal Vault chỉ nằm trên laptop, không bao giờ lên AWS.
