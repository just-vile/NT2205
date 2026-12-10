# GĐ1 — Hạ tầng và PKI (14/12 – 20/12/2026): báo cáo hoàn thành

Ngày thực hiện: 08/12/2026 (làm sớm so với lịch). Trạng thái: **hoàn thành**. Còn một số việc nên làm tay ở §6.

## 1. Sản phẩm đầu ra

| Sản phẩm (theo kế hoạch) | Vị trí | Trạng thái |
|---|---|---|
| Script cloud-init cài k3s (1 control plane, 2 worker) | [infra/cloud-init/k3s-server.sh](../../infra/cloud-init/k3s-server.sh), [k3s-agent.sh](../../infra/cloud-init/k3s-agent.sh), [k3s.env](../../infra/cloud-init/k3s.env); nối vào `user_data` trong [infra/main.tf](../../infra/main.tf); máy đang chạy dùng cùng script qua `make k3s` | ✅ |
| `make deploy` cài bằng Helm: Knative Serving + Kourier, PostgreSQL, Keycloak, Vault, OPA, Loki/Grafana | [platform/deploy.sh](../../platform/deploy.sh), values trong [platform/](../../platform/), phiên bản ghim trong [platform/versions.env](../../platform/versions.env) | ✅ |
| Root CA offline trên laptop: token SoftHSM2, khóa ECDSA P-384 sinh trong token, tự ký qua PKCS#11 | [pki/root-ca.sh](../../pki/root-ca.sh), [pki/openssl.cnf](../../pki/openssl.cnf), [pki/certs/root-ca.crt](../../pki/certs/root-ca.crt) | ✅ |
| Vault PKI: CSR Intermediate sinh trong Vault, ký trên laptop, nạp lại chain; `pathlen` + name constraints | [vault/vault.sh](../../vault/vault.sh) `pki`, [pki/certs/vault-intermediate.crt](../../pki/certs/vault-intermediate.crt) | ✅ |
| Baseline P0: ba service Python, API key tĩnh, connection string DB trong biến môi trường, tin theo IP nội bộ | [services/p0/](../../services/p0/) | ✅ |
| Thử xóa cụm rồi dựng lại | `make rebuild`; [evidence/rebuild-20261208T092750Z.log](evidence/rebuild-20261208T092750Z.log) | ✅ |
| Thêm: `make unseal`, `make vault-init`, `make verify`, `make p0-smoke` | [Makefile](../../Makefile), [scripts/cluster.sh](../../scripts/cluster.sh) | ✅ |

## 2. Cụm đã dựng

| Node | Vai trò (nhãn `nt2205.lab/role`) | Taint | Thành phần chạy trên đó |
|---|---|---|---|
| cp-01 | control-plane | `CriticalAddonsOnly=true:NoExecute` | k3s server, CoreDNS, metrics-server, local-path-provisioner |
| wk-01 | app | — | Knative operator + Serving + Kourier, baseline P0 (ns `p0`), pod `rogue` |
| wk-02 | security | `nt2205.lab/role=security:NoSchedule` | Vault, Keycloak, OPA, PostgreSQL (CNPG), Loki, Alloy, Prometheus, Grafana |

k3s v1.37.3+k3s1 (containerd 2.3.7), flannel VXLAN, Traefik và ServiceLB tắt, `secrets-encryption` bật, API server `anonymous-auth=false`. Mức dùng bộ nhớ sau khi cài đủ: cp-01 1,4 GiB (37%), wk-01 1,4 GiB (18%), wk-02 3,0 GiB (38%).

Join token của worker **không** nằm trong `user_data` (đọc được qua API AWS): `make k3s` đọc token trên cp-01 qua SSH và ghi thẳng vào `/etc/rancher/k3s/agent-token` (0600) của worker. Token chỉ đi qua bộ nhớ của laptop.

Pod Security Admission `enforce=baseline` (cảnh báo ở mức `restricted`) cho `shop`, `edge`, `rogue`, `p0`, `security`, `data`, `observability`: pod `hostNetwork` bị từ chối (SR-15, tiền đề cho AT-15).

Không có endpoint công khai. Kourier là Service ClusterIP; Grafana, Keycloak, Vault UI và Prometheus truy cập bằng `bash scripts/cluster.sh forward <tên>` (SSH tunnel + port-forward).

## 3. Chuỗi PKI

| | Root CA (M1) | Vault PKI Intermediate (M2) |
|---|---|---|
| Nơi sinh và giữ khóa | Token SoftHSM2 `nt2205-root` trong WSL trên laptop: `sensitive, always sensitive, never extractable` | Vault `pki_int`, khóa `internal` (không xuất được), storage mã hóa barrier |
| Thuật toán | ECDSA P-384, `ecdsa-with-SHA384` | ECDSA P-256, Root ký bằng `ecdsa-with-SHA384` |
| Extension | `CA:TRUE` (critical), `keyCertSign, cRLSign` | `CA:TRUE, pathlen:1`, `keyCertSign, cRLSign`, `nameConstraints=critical, permitted;URI:nt2205.lab`, AKI/SKI |
| Hiệu lực | 08/12/2026 – 05/12/2036 | 08/12/2026 – 08/12/2027 |
| Serial | `5ECDF9B5EDB37B49483D91EFF36828ED` | `3FDFE0CB92008A57CDDAF3BE99CCDB2F` |
| SHA-256 | `A6:64:E0:1A:…:AE:A9:2E:C4` | `EA:1C:40:13:…:65:AC:A0:1F:ED` (bản phát hành sau `make rebuild`) |

Quy trình (`make pki-intermediate`):

1. Vault sinh CSR, khóa P-256 không rời Vault.
2. CSR được chuyển qua SSH về laptop.
3. `pki/root-ca.sh sign` kiểm chữ ký CSR, từ chối nếu không phải P-256, rồi ký qua engine PKCS#11. Extension do Root quyết định, không chép từ CSR.
4. Chain Intermediate + Root được nạp lại bằng `set-signed`, rồi cấu hình URL AIA/CRL.
5. Vault cấp hai leaf thử (TTL 5 phút, không lưu) để kiểm tra name constraints.
6. Script kiểm tra bằng `openssl verify`.

Khóa Root không bao giờ rời laptop. PIN đưa vào OpenSSL bằng `-passin file:`, không nằm trong argv.

## 4. Vault: init, unseal, không giữ root token

- `make vault-init`: `operator init` Shamir 5/3. Mỗi mảnh mã hóa riêng (`openssl enc` AES-256-CBC, PBKDF2-SHA256 600 000 vòng) vào `~/.nt2205/vault/unseal-N.enc` trên laptop. Script thử mã hóa/giải mã trước khi init: init chỉ trả mảnh một lần.
- Root token ban đầu bị thu hồi ngay. Khi cần quyền root, `vault.sh root-shell` tạo token tạm bằng generate-root (3 mảnh + OTP do Vault sinh). Token được giải mã trên laptop và gửi trong nội dung script qua stdin, rồi tự thu hồi khi script kết thúc. `vault.sh revoke-roots` thu hồi mọi root token còn sót.
- Mảnh unseal và token chỉ đi qua: file mã hóa trên laptop → bộ nhớ laptop → SSH → stdin của `kubectl exec`. Chúng không nằm trong argv, biến môi trường của pod hay đĩa EC2.
- `make unseal` dùng 3/5 mảnh. Đã kiểm sau chu kỳ tắt/bật lab (§5).

## 5. Điều kiện hoàn thành và bằng chứng

Điều kiện trong kế hoạch: *openssl verify xác minh được chain Root → Intermediate và baseline chạy được luồng đặt hàng.*

| Kiểm tra | Kết quả | Bằng chứng |
|---|---|---|
| `openssl verify -x509_strict -CAfile root-ca.crt <Intermediate đang dùng trong Vault>` | **OK**; Intermediate trong Vault trùng byte với bản Root đã ký | [pki-chain-20261208T095138Z.txt](evidence/pki-chain-20261208T095138Z.txt) §2–3 |
| Name constraints: leaf `spiffe://nt2205.lab/...` do Vault cấp, verify qua chain | OK | như trên §4 |
| Name constraints: xin leaf `spiffe://evil.lab/...` | Vault **từ chối cấp**: `x509: a root or intermediate certificate is not authorized to sign for this name` | như trên §4 |
| Baseline P0: `POST /orders` → order-svc → payment-svc → PostgreSQL | HTTP 201, order `paid`; `GET /report` đếm đúng | [p0-smoke-20261208T095103Z.txt](evidence/p0-smoke-20261208T095103Z.txt) §1 |
| P0: thiếu API key | 401 | như trên §2 |
| P0 điểm yếu W6: report-svc tạo payment | 201 (cần so với AT-08 ở GĐ6) | như trên §3 |
| P0 điểm yếu W1/W2/W5: pod `rogue` + API key bị lộ tạo payment và đọc số thẻ plaintext | 201 / 200 | như trên §4 |
| 3 node Ready, vai trò và taint đúng; mọi pod Running | Đạt | [cluster-verify-20261208T094816Z.txt](evidence/cluster-verify-20261208T094816Z.txt) §1–4 |
| PSA: pod `hostNetwork` trong `rogue` | Bị từ chối (`violates PodSecurity "baseline"`) | như trên §5 |
| Knative: ksvc `hello` qua Kourier; scale-to-zero | Trả `Hello nt2205 GD1!`; 1 pod → 0 pod sau 100 s | như trên §6 |
| PostgreSQL chỉ nhận TLS | `sslmode=require` → TLSv1.3; `sslmode=disable` → `pg_hba.conf rejects … no encryption` | như trên §7 |
| Vault unseal, Keycloak `/health/ready` UP, OPA `/health` 200 (HTTPS), Loki ready và có log từ 9 namespace | Đạt | như trên §8 |
| Xóa cụm (`k3s-uninstall` trên 3 máy, mất cả PV) rồi dựng lại | Dựng lại toàn bộ trong khoảng 14,7 phút (13 phút 8 giây tới bước PKI, cộng 1 phút 34 giây PKI + P0). Một lần SSH tới cp-01 timeout tạm thời làm `make rebuild` dừng ở bước PKI; đã thêm `ConnectionAttempts=3` và chạy nốt các bước còn lại (ghi trong log) | [rebuild-20261208T092750Z.log](evidence/rebuild-20261208T092750Z.log), [pki-chain-20261208T094216Z.txt](evidence/pki-chain-20261208T094216Z.txt), [p0-smoke-20261208T094218Z.txt](evidence/p0-smoke-20261208T094218Z.txt) |
| `lab-down` → `lab-up` → `make unseal` | Dừng + bật 159 s; cụm tự phục hồi, Vault sealed → unseal 3/5; không pod lỗi sau 305 s | [lab-cycle-20261208T094306Z.txt](evidence/lab-cycle-20261208T094306Z.txt) |
| `terraform plan` sau khi thêm cloud-init k3s | Không thay đổi tài nguyên (`user_data` nằm trong `ignore_changes`) | chạy lại `terraform -chdir=infra plan` |

## 6. Việc còn lại nên làm tay

1. **Snapshot EBS sau GĐ1** (kế hoạch, mục vận hành). Khi lab đang tắt, chạy `aws ec2 create-snapshot` cho 3 ổ gốc, gắn tag `project=nt2205`. Snapshot tính phí lưu trữ.
2. **Passphrase mảnh unseal** đang ở `~/.nt2205/vault-shares.pass` trên laptop. Chép vào trình quản lý mật khẩu, xóa file, rồi dùng biến `NT2205_VAULT_PASS`. Tương tự với `root-ca.pin` / `so.pin` trong `~/.nt2205/` của WSL.
3. **Sao lưu ngoại tuyến** `~/.nt2205/` của WSL (token SoftHSM2). Mất thư mục này thì mất Root CA.

## 7. Sai khác so với kế hoạch và lý do

| Kế hoạch | Thực tế | Lý do |
|---|---|---|
| OpenSSL 3 + **pkcs11-provider** | OpenSSL 3.0.2 + **engine** `pkcs11` (libp11 0.4.11) trong WSL Ubuntu 22.04 | Ubuntu 22.04 chưa có gói pkcs11-provider. Engine vẫn chỉ dùng khóa qua PKCS#11 (không thấy byte khóa). Khi nâng WSL lên 24.04 có thể đổi sang provider |
| Helm chart PostgreSQL (thường là Bitnami) | **CloudNativePG** operator + Cluster CR | Image Bitnami miễn phí không còn được cập nhật; CNPG dùng image PostgreSQL chính thức và có TLS sẵn. Thêm `pg_hba` chỉ nhận `hostssl` + SCRAM |
| Promtail | **Grafana Alloy** (`loki.source.kubernetes`, một replica trên wk-02) | Promtail đã EOL. Alloy đọc log qua API nên không cần hostPath, chạy được dưới PSA baseline |
| Prometheus đầy đủ | Chỉ server + kube-state-metrics, không node-exporter | node-exporter cần hostNetwork/hostPID, trái PSA baseline |
| "helm install Knative" | Chart `knative-operator` + CR `KnativeServing` (Kourier, ClusterIP, domain `<svc>.<ns>.example`) | Knative Serving không có chart Helm chính thức cho chính nó; operator là đường Helm được hỗ trợ |
| Keycloak (không ghi chart) | `codecentric/keycloakx` (image chính thức Keycloak 26.8.1) | Chart dùng image upstream, không phụ thuộc Bitnami |
| `make deploy` chạy từ laptop | `make deploy` đóng gói repo, đẩy qua SSH và chạy `helm` **trên cp-01** | Không phải mở tunnel API server từ Windows; laptop chỉ cần SSH |
| Image đẩy lên GHCR | Image P0 nạp thẳng vào containerd của wk-01 (`docker save` → SSH → `k3s ctr images import`) | GHCR làm ở GĐ3 cùng ghim digest; P0 không cần registry |
| Thu hồi root token sau khi cấu hình | Có, cộng thêm generate-root cho mỗi lần cần quyền root. Vault 2.x bắt xác thực cho `sys/generate-root` (HCSEC-2026-08 / CVE-2026-5807), nên phải đặt `enable_unauthenticated_access = ["generate-root"]` | Giữ thuộc tính "không ai giữ root token thường trực". Đánh đổi: ai tới được cổng 8200 trong cụm có thể **hủy** một lần generate-root đang dở (chỉ ảnh hưởng tính sẵn sàng); vẫn không lấy được token nếu không có 3 mảnh. GĐ5 xem xét NetworkPolicy giới hạn 8200 |
| Kênh tới Vault | Listener HTTP trong cụm ở GĐ1 | Chưa có CA nội bộ trước khi dựng PKI. GĐ5 bật TLS listener bằng chứng chỉ do chính `pki_int` cấp. Hiện mảnh unseal đi qua SSH + `kubectl exec` (TLS tới API server), không qua HTTP của Vault |
| Thuộc tính khóa Root | Khóa riêng có `Usage: decrypt, sign, unwrap` | `pkcs11-tool` 0.22 bỏ qua `--usage-sign`. Với khóa EC không có phép giải mã PKCS#11 tương ứng nên không ảnh hưởng thực tế. Có thể tạo lại khóa với template chặt hơn nếu cần |
| — | Thêm: taint `CriticalAddonsOnly` trên cp-01, `secrets-encryption` và `anonymous-auth=false` cho k3s, Secret sinh ngẫu nhiên lúc deploy | Tách vai trò node đúng [05-architecture.md](../GD0/05-architecture.md) §3.1, không có mật khẩu tĩnh trong repo |

## 8. Rủi ro và ghi chú kỹ thuật

- **Chart Grafana bị đánh dấu deprecated.** `grafana/grafana` 10.5.15 có `deprecated: true`; chart kế nhiệm là `grafana-community/grafana` (14.8.0, Grafana 13.4). Bản hiện tại chạy đúng; chuyển chart ở GĐ5 khi dựng dashboard audit.
- **Intermediate cũ** (serial `3808B4FB…`, phát hành trước khi thử `make rebuild`) vẫn còn hạn tới 08/12/2027, nhưng khóa của nó đã bị hủy cùng storage Vault khi gỡ cụm. Root chưa có CRL. Nếu cần chặt chẽ, phát hành CRL của Root có thu hồi serial này (bản sao ở `~/.nt2205/issued/`).
- **PIN SoftHSM2 và passphrase mảnh unseal đang nằm trong file trên laptop** (ngoài repo, quyền 0600/0700). Đây là tiện lợi cho lab; xem §6.
- **Kết nối SSH** qua Cloudflare WARP thỉnh thoảng timeout. Mọi script đã dùng `ConnectionAttempts=3`.

## 9. Đầu vào cho GĐ2

- SPIRE Server trên cp-01 cần toleration `CriticalAddonsOnly`. `UpstreamAuthority "vault"` dùng mount `pki_int`; đường `pki_int/root/sign-intermediate` sẽ ký CA của SPIRE (`pathlen:0`, nằm trong `pathlen:1` của Intermediate). Kiểm tra chain 3 tầng bằng `openssl verify -CAfile root-ca.crt -untrusted vault-int.pem -untrusted spire-ca.pem svid.pem`.
- Cấu hình Vault cho SPIRE (Kubernetes auth, policy ký) chạy qua `bash vault/vault.sh root-shell < script`.
- Knative: kiểm tra mount SPIFFE CSI cho payment-svc (feature flag trong `config-features`, đặt qua `spec.config.features` của `KnativeServing` trong [platform/knative/serving.yaml](../../platform/knative/serving.yaml)).
- Namespace `shop`, `edge`, `security` đã có PSA; `rogue` có pod `attacker` (busybox, không Secret) để tái dùng cho AT-01/AT-15.
