# Pha 5 — Security Architecture (bản AWS EC2)

Phiên bản: GĐ0, 08/12/2026. Thay thế bản Pha 5 dùng Azure/AKS. Pha 1–4 và Pha 6 giữ nguyên, chỉ bổ sung giả định tin cậy vào AWS ([aws-trust-addendum.md](aws-trust-addendum.md)).

Câu hỏi của Pha 5: danh tính được thiết lập và xác thực ở đâu, trust anchor lấy từ đâu, kênh an toàn đặt ở đâu, khóa sinh/lưu/xoay/thu hồi/hủy ở đâu, và chuyện gì xảy ra khi một thành phần bị chiếm.

## 1. Thay đổi so với bản Azure

EC2 chỉ cung cấp máy ảo. Cụm k3s, SPIRE, Vault, OPA, Keycloak và Knative đều tự cài và tự vận hành. Không dùng dịch vụ managed của AWS (EKS, KMS, IAM Roles Anywhere, Secrets Manager, IAM instance profile) làm thành phần định danh hay quản lý khóa, để mọi khóa và chính sách cấp phát đều quan sát và kiểm thử được.

| Vai trò trong Topic 26 | Phương án Azure cũ | Phương án tự host trên EC2 | Ghi chú thiết kế |
|---|---|---|---|
| Runtime serverless | Azure Functions | Knative Serving + Kourier trên k3s | Scale-to-zero để đo cold start và cấp SVID cho instance mới |
| Workload identity authority | Managed Identity / Workload Identity | SPIRE Server + SPIRE Agent (DaemonSet), SPIFFE CSI Driver | Node attestation `k8s_psat`; workload attestation `k8s` theo namespace + service account + image |
| Root CA | Do Azure quản lý | Root CA offline trên laptop (OpenSSL 3 + SoftHSM2 qua PKCS#11) | Khóa root không bao giờ lên AWS |
| Intermediate CA, KMS | Key Vault | Vault PKI (Intermediate) + Vault Transit (KEK, khóa ký STS, khóa neo audit) | SPIRE dùng `UpstreamAuthority "vault"` |
| Secret động | Key Vault secrets | Vault Database secrets engine (PostgreSQL) | Lease 15 phút, mỗi service một role |
| OIDC người dùng | Entra ID | Keycloak (realm `nt2205`) | Phát token gốc cho luồng ủy quyền |
| Liên kết workload ↔ Vault | Entra federated credential | SPIRE OIDC Discovery Provider + Vault JWT auth | Vault xác minh JWT-SVID qua JWKS của SPIRE, không cần secret tĩnh |
| PDP | Azure RBAC / Entra app roles | OPA (Rego), gọi từ PEP Python | Theo service_id + resource + action + tenant + context, có version |
| Delegation / STS | Entra On-Behalf-Of | STS Python theo RFC 8693 | Tách subject/actor, thu hẹp audience và scope |
| Audit | Azure Monitor | Loki + Promtail + Grafana, Prometheus | Log JSON có chuỗi băm |
| Hạ tầng | AKS + VNet + NSG | 3 EC2 + VPC + security group (Terraform, state local) | IMDSv2 bắt buộc, không instance profile |

## 2. Sơ đồ kiến trúc bảo mật

```mermaid
flowchart LR
  subgraph LAPTOP["Laptop quản trị (ngoài AWS) — TB0"]
    ROOT["Root CA offline<br/>ECDSA P-384 trong SoftHSM2"]
    SHARES["5 mảnh Shamir unseal<br/>(ngưỡng 3)"]
    TF["Terraform state local<br/>SSH key nt2205-lab"]
  end

  subgraph AWS["AWS ap-southeast-2 — VPC 10.20.0.0/16 — TB1 (nhà cung cấp hạ tầng)"]
    subgraph CP["cp-01 (c7i-flex.large)"]
      K3S["k3s server"]
      SPIRES["SPIRE Server<br/>CA ký SVID, TTL 24h"]
      OIDC["OIDC Discovery<br/>(JWKS JWT-SVID)"]
    end
    subgraph WK1["wk-01 (m7i-flex.large) — workload ứng dụng"]
      AG1["SPIRE Agent + CSI"]
      GW["gateway (ns edge)"]
      KOU["Kourier (kết thúc TLS)"]
      ORD["order-svc"]
      PAY["payment-svc (Knative)"]
      REP["report-svc (đối chứng)"]
      ROGUE["pod rogue (kẻ tấn công)"]
    end
    subgraph WK2["wk-02 (m7i-flex.large) — dịch vụ bảo mật"]
      AG2["SPIRE Agent + CSI"]
      VAULT["Vault: PKI Intermediate,<br/>Transit, Database, JWT auth"]
      KC["Keycloak realm nt2205"]
      STS["STS (RFC 8693)"]
      OPA["OPA (PDP)"]
      PG[("PostgreSQL<br/>payments: envelope")]
      LOKI["Loki / Grafana / Prometheus"]
    end
  end

  ROOT -. "ký Intermediate (thủ công, ngoại tuyến)" .-> VAULT
  SHARES -. "make unseal qua SSH tunnel" .-> VAULT
  VAULT -- "ký CA của SPIRE" --> SPIRES
  SPIRES -- "X.509/JWT-SVID qua Agent" --> AG1 & AG2
  AG1 -- "Workload API (CSI socket)" --> ORD & PAY & REP & GW
  AG2 -- "Workload API" --> STS
  GW -- "mTLS" --> ORD
  ORD -- "mTLS + JWT-SVID" --> STS
  ORD -- "mTLS + token ủy quyền (đường trực tiếp)" --> PAY
  ORD -- "RFC 9421 + JWT-SVID qua proxy" --> KOU --> PAY
  PAY -- "JWT-SVID → Vault token" --> VAULT
  PAY -- "credential động" --> PG
  ORD & PAY & REP -- "PEP → PDP" --> OPA
  VAULT -- "JWKS" --- OIDC
  ROGUE -. "AT-01, AT-15: bị chặn" .-> PAY
```

Điểm then chốt: Root CA ký Intermediate trong Vault; Vault ký CA của SPIRE; SPIRE cấp SVID cho từng service. report-svc có SVID hợp lệ nhưng vẫn bị payment-svc (exact ID), OPA (policy) và Vault (key policy) từ chối.

## 3. Hạ tầng AWS (đã dựng ở GĐ0)

### 3.1 Máy ảo

| Máy | Vai trò | Loại instance | vCPU / RAM | EBS gp3 (mã hóa) | IP riêng | Thành phần |
|---|---|---|---|---|---|---|
| cp-01 | k3s control plane, jump host SSH | c7i-flex.large | 2 / 4 GiB | 30 GB | 10.20.1.10 | k3s server, SPIRE Server, OIDC Discovery Provider |
| wk-01 | Worker ứng dụng | m7i-flex.large | 2 / 8 GiB | 40 GB | 10.20.1.21 | Knative + Kourier, gateway, order/payment/report-svc, SPIRE Agent |
| wk-02 | Worker bảo mật | m7i-flex.large | 2 / 8 GiB | 40 GB | 10.20.1.22 | Vault, Keycloak, PostgreSQL, OPA, STS, Loki/Grafana/Prometheus, SPIRE Agent |
| Laptop | Root CA offline, máy điều khiển | — | — | — | — | OpenSSL 3, SoftHSM2, Terraform, kubectl, ssh, k6 |

AMI: Ubuntu Server 24.04 LTS của Canonical (`ami-02929a2256f3ab695`, bản 20261205). Terraform bỏ qua thay đổi AMI sau khi tạo để máy không bị thay khi Canonical ra bản mới.

Tách vai trò wk-01/wk-02 là quyết định bảo mật, không chỉ để chia tải: SPIRE Agent cấp SVID cho mọi workload trên node của nó, nên một node bị chiếm làm lộ danh tính của mọi workload trên node đó. Đặt Vault, STS và Keycloak trên wk-02, tách khỏi workload ứng dụng và pod `rogue` trên wk-01, giới hạn thiệt hại khi wk-01 bị chiếm. Taint/nodeSelector thực thi việc này từ GĐ1.

### 3.2 Mạng và security group

- VPC `10.20.0.0/16`, một public subnet `10.20.1.0/24` ở `ap-southeast-2a`. Không NAT Gateway, không Elastic IP; IPv4 công khai tự cấp (đổi sau mỗi lần stop/start).
- Default security group của VPC bị xóa hết rule.
- Security group `lab-nodes`:

| Hướng | Giao thức / cổng | Nguồn / đích | Mục đích |
|---|---|---|---|
| Vào | Tất cả | Chính `lab-nodes` | k3s API 6443/tcp, kubelet 10250/tcp, flannel VXLAN 8472/udp, SPIRE 8081/tcp, NodePort nội bộ |
| Vào | 22/tcp | Danh sách IP /32 của laptop quản trị | SSH |
| Ra | Tất cả | 0.0.0.0/0 | apt, image container, Helm chart |

- Không cổng nào khác mở ra Internet. Grafana, Keycloak, Vault UI và gateway truy cập bằng `ssh -L` qua cp-01.
- **Rule mạng không phải quyết định tin cậy.** Security group chỉ giảm bề mặt tấn công từ Internet. Bên trong cụm, mọi pod (kể cả `rogue`) đều tới được mọi cổng; việc chặn là nhiệm vụ của mTLS/SPIFFE ID, OPA và Vault policy (I1, SR-01). AT-01 kiểm chứng điều này.

**Sai khác so với kế hoạch (SSH):** laptop đi Internet qua Cloudflare WARP, IP egress thay đổi theo đích và theo thời gian (đã quan sát `104.28.205.71/.73/.74`, `104.28.237.74`). Vì vậy:

1. `admin_cidrs` là danh sách các địa chỉ /32 thay vì một /32. `make lab-ip` lấy mẫu lại IP và cộng dồn vào danh sách.
2. Chỉ cp-01 nhận SSH trực tiếp; wk-01/wk-02 truy cập qua `ProxyJump cp-01` bằng IP riêng, nên chỉ cần một đích ổn định.
3. Rủi ro còn lại: IP egress của WARP dùng chung với người dùng WARP khác, nên những người đó tới được cổng 22 (vẫn phải có khóa SSH ed25519; Ubuntu cloud image tắt đăng nhập bằng mật khẩu). Phương án thay thế đã viết sẵn trong Terraform là EC2 Instance Connect Endpoint (`enable_eice = true`): SSH qua API AWS có xác thực IAM, không phụ thuộc IP nguồn. Lần tạo đầu cần quyền `iam:CreateServiceLinkedRole`, mà IAM user `terraform` hiện chưa có.

### 3.3 Metadata service và quyền AWS của máy

- IMDSv2 bắt buộc (`HttpTokens=required`) và `HttpPutResponseHopLimit=1`: response PUT lấy token có TTL IP = 1, nên pod sau veth/flannel (thêm 1 hop) không nhận được token.
- Không gắn IAM instance profile: kể cả khi lấy được token, `iam/security-credentials/` trả 404 (đã kiểm ở GĐ0).
- Pod dùng `hostNetwork` nằm cùng network namespace với host nên **vẫn** tới IMDS. Do đó namespace `shop`, `edge`, `rogue` gắn Pod Security Admission mức `baseline` trở lên (cấm `hostNetwork`) từ GĐ1. Chỉ thành phần hệ thống (SPIRE Agent, CSI driver) được chạy đặc quyền.
- AT-15 kiểm thử từ pod `rogue`.

### 3.4 Lưu trữ

EBS gp3 bật mã hóa (khóa AWS-managed). Đây là lớp bảo vệ của AWS, nằm ngoài kiến trúc tin cậy của đồ án; nó chống mất ổ vật lý, không chống người có quyền trên tài khoản AWS. Dữ liệu nhạy cảm trên EBS được bảo vệ thêm bằng cơ chế của chính đồ án: storage Vault mã hóa bằng barrier key (cần unseal), dữ liệu thanh toán theo envelope encryption, khóa CA của SPIRE chỉ trong RAM (§6).

### 3.5 Vận hành

- `make lab-up` / `make lab-down` (hoặc `bash scripts/lab.sh up|down`, `scripts/lab.ps1` trên Windows) bật/tắt cả 3 máy theo tag `project=nt2205`.
- Sau mỗi lần bật: Vault ở trạng thái sealed, chạy `make unseal` với 3/5 mảnh Shamir; SPIRE Agent tự attest lại và nhận SVID mới. Đây cũng là một lần kiểm thử tự nhiên cho AT-05.
- Snapshot EBS sau GĐ1 và GĐ2.

## 4. Trust domain và danh tính

Trust domain duy nhất `spiffe://nt2205.lab`. Danh sách SPIFFE ID, selector, service registry và ma trận gọi được phép đã chốt trong [identities.md](identities.md) và bản máy đọc [platform/identities/registry.yaml](../../platform/identities/registry.yaml).

| Thực thể (ontology) | Hiện thực trên EC2 | Danh tính |
|---|---|---|
| Logical Service | order-svc, payment-svc, report-svc, sts, gateway | SPIFFE ID (ổn định qua mọi instance) |
| Workload Instance | Pod / revision Knative | Không có danh tính riêng; nhận SVID của service sau attestation; serial SVID khác nhau |
| Host / Node | cp-01, wk-01, wk-02 | Danh tính node SPIRE `spiffe://nt2205.lab/spire/agent/k8s_psat/nt2205/<node-uid>`; không có quyền ứng dụng |
| Human | Người dùng realm `nt2205` | `sub` Keycloak |
| Identity Authority | SPIRE Server (+ Vault PKI phía trên) | — |
| Policy Authority | OPA | `policy_version` |
| KMS | Vault Transit | `key_name` + `key_version` |

## 5. Mô hình xác thực và tin cậy

### 5.1 Chuỗi bootstrap (B0–B5 của đặc tả)

| Bước | Hiện thực | Kiểm tra / đầu ra |
|---|---|---|
| B0 Platform enrollment | Root CA (laptop) ký Intermediate trong Vault PKI; SPIRE Server lấy CA từ Vault (`UpstreamAuthority vault`); trust bundle của `nt2205.lab` phát qua Workload API và OIDC Discovery | Chain Root → Vault Int → SPIRE CA kiểm bằng `openssl verify` |
| B1 Instance start | kubelet/Knative tạo pod với service account đã định | Pod spec, service account token có audience `spire-server` |
| B2 Attestation | Node: `k8s_psat` (SPIRE Server xác minh projected SA token của Agent qua TokenReview). Workload: Agent hỏi kubelet về pod gọi Workload API (ns, sa, image) | Khớp entry `ClusterSPIFFEID` → service_id |
| B3 Credential issuance | Agent sinh cặp khóa, Server ký X.509-SVID (TTL 1h) và JWT-SVID (TTL 5m) | SVID chỉ chứa một URI SAN |
| B4 Credential use | mTLS TLS 1.3 (đường trực tiếp); RFC 9421 + JWT-SVID (qua proxy); JWT-SVID → Vault JWT auth | Exact SPIFFE ID, aud, exp, PoP |
| B5 Authorization | PEP trong service → OPA; Vault policy; STS policy | Permit/Deny + `policy_version` + lý do → audit |

### 5.2 Hai lớp xác thực

- **Transport (Track C):** mTLS bằng X.509-SVID, hiện thực trong Python (thư viện nội bộ `trustkit`), không dùng service mesh, để logic kiểm tra exact SPIFFE ID, trust bundle và hạn chứng chỉ lộ rõ và kiểm thử được.
- **Ứng dụng (Track D):** khi request đi qua Kourier/gateway kết thúc TLS, mTLS không còn đầu cuối. Bên gọi ký request theo RFC 9421 bằng khóa của X.509-SVID và gửi kèm JWT-SVID (aud = bên nhận) cùng chứng chỉ SVID. Bên nhận xác minh chain + exact ID của chứng chỉ, chữ ký, và `sub` của JWT-SVID trùng SPIFFE ID trong chứng chỉ. Proxy không giả được chữ ký nên không giả được danh tính hay sửa body/header (AT-07).

### 5.3 Phân quyền và ủy quyền

- PEP trong từng service gọi OPA với `input = {caller_spiffe_id, subject, actor, resource, action, tenant, context}`; timeout hoặc lỗi → Deny (fail-closed).
- Luồng ủy quyền: người dùng đăng nhập Keycloak → gateway → order-svc. order-svc đổi token ở STS (RFC 8693), nhận token mới với `sub = user`, `act = {sub: spiffe://nt2205.lab/ns/shop/sa/order-svc}`, `aud = spiffe://nt2205.lab/ns/shop/sa/payment-svc`, scope hẹp hơn, TTL 2 phút, `cnf` gắn với X.509-SVID của order-svc. Token gốc của người dùng không bao giờ được forward tới payment-svc.

### 5.4 Truy cập khóa và secret

- Service đăng nhập Vault bằng JWT-SVID (aud = `vault`); role Vault ràng buộc `bound_subject` = SPIFFE ID của service, nhận Vault token TTL 10 phút với policy riêng.
- payment-svc dùng Transit `payments-kek` để wrap/unwrap DEK; report-svc không có policy cho key này (AT-12).
- Credential PostgreSQL do Vault Database engine cấp, lease 15 phút, mỗi service một role quyền tối thiểu.

## 6. Kiến trúc quản lý khóa

| Khóa / credential | Sinh ở đâu | Lưu ở đâu | Ai dùng | Xoay vòng | Thu hồi / hủy |
|---|---|---|---|---|---|
| Root CA (P-384) | Trong token SoftHSM2 trên laptop | Token SoftHSM2 (không xuất được), không bao giờ lên AWS | Người quản trị, chỉ khi ký Intermediate | 10 năm (thực tế: hết đồ án) | Xóa token sau đồ án |
| Vault PKI Intermediate (P-256) | Trong Vault (CSR, khóa type `internal`) | Storage Vault, mã hóa barrier | Vault, khi ký CA của SPIRE | 1 năm; ký lại bằng Root | Root ngừng tin: phát hành Intermediate mới, cập nhật bundle |
| CA ký SVID của SPIRE (P-256) | SPIRE Server | **RAM** (`KeyManager "memory"`) để khóa không nằm trên EBS | SPIRE Server | 24 giờ, chuẩn bị trước ở 1/2 TTL | Mất khi restart (CA mới từ Vault); CA cũ còn trong bundle tới khi hết hạn |
| X.509-SVID key (P-256) | SPIRE Agent trên node | RAM của Agent và workload (qua Workload API/CSI) | Workload | 1 giờ, xoay ở 30 phút | Xóa entry → không gia hạn; hết hạn tự nhiên |
| Khóa ký JWT-SVID (P-256) | SPIRE Server | RAM | SPIRE Server | Theo CA 24 giờ | JWKS chỉ còn khóa hiện hành |
| `payments-kek` (AES-256-GCM) | Vault Transit | Storage Vault, không xuất được | payment-svc (qua API) | `make rotate-kek`; rewrap | Nâng `min_decryption_version` |
| DEK (AES-256) | payment-svc, cho mỗi bản ghi | Chỉ lưu dạng đã wrap trong PostgreSQL; plaintext chỉ trong RAM khi dùng | payment-svc | Mỗi lần ghi một DEK mới | Xóa bản ghi / rotate KEK + rewrap |
| `sts-signing` (ECDSA P-256) | Vault Transit | Vault, không xuất được | STS | Định kỳ / khi nghi lộ; JWKS chứa version cũ đến hết TTL token | Xóa version cũ khỏi JWKS |
| `audit-anchor` (Ed25519) | Vault Transit | Vault | Bộ ghi audit của mỗi service | Theo đợt | — |
| Credential PostgreSQL | Vault Database engine | Vault + RAM của service | Từng service | Lease 15 phút | `vault lease revoke` |
| Khóa realm Keycloak | Keycloak | DB của Keycloak (wk-02) | Keycloak | Xoay khóa realm | — |
| Mảnh unseal Vault (Shamir 3/5) | `vault operator init` | Laptop, mỗi mảnh một file mã hóa riêng; không lên AWS | Người quản trị | Rekey khi nghi lộ | — |
| Khóa SSH `nt2205-lab` (Ed25519) | Laptop | `~/.ssh/nt2205-lab` | Người quản trị | Khi nghi lộ | Xóa key pair trong AWS |
| Credential IAM `terraform` | AWS | `~/.aws/credentials` trên laptop | Terraform, AWS CLI | Xoay access key định kỳ | Vô hiệu hóa key |

Chi tiết thuật toán, tham số và cây khóa: [07-crypto-design.md](07-crypto-design.md).

## 7. Ranh giới bảo mật và vị trí control

| Ranh giới | Mô tả | Control đặt tại đó |
|---|---|---|
| TB0 Laptop ↔ AWS | Trust anchor và mảnh unseal ở ngoài AWS | Root CA ngoại tuyến; unseal thủ công; SSH bằng khóa |
| TB1 Internet ↔ VPC | Chỉ cổng 22 từ IP quản trị | Security group, SSH tunnel |
| TB2 Node ↔ cụm | Node chỉ nhận danh tính sau `k8s_psat` | SPIRE node attestation |
| TB3 Pod ↔ Workload API | Pod chỉ nhận SVID của service được đăng ký cho nó | Workload attestation (ns, sa, image) |
| TB4 Service ↔ service | Không tin mạng cụm | mTLS exact ID; RFC 9421 qua proxy |
| TB5 Service ↔ tài nguyên | Đã xác thực chưa đủ | OPA (PEP fail-closed), Vault policy theo SPIFFE ID, role DB riêng |
| TB6 Người dùng ↔ service | Quyền người dùng không tự lan theo chuỗi gọi | Keycloak + STS (RFC 8693) |
| TB7 Workload ↔ AWS | Workload không dùng danh tính của máy | IMDSv2 hop limit 1, không instance profile, cấm hostNetwork |

## 8. Phân tích khi một thành phần bị chiếm

| Thành phần bị chiếm | Kẻ tấn công làm được | Không làm được | Giới hạn thiệt hại |
|---|---|---|---|
| Pod `rogue` | Gửi lưu lượng tới mọi cổng trong cụm | Nhận SVID; vượt mTLS; lấy IMDS token | Chỉ còn DoS |
| report-svc | Dùng SVID của chính nó | Gọi `POST /payments`; giả làm order-svc; dùng `payments-kek` | Quyền đọc báo cáo tổng hợp |
| order-svc | Gọi payment-svc với danh tính của nó | Tạo token ủy quyền không có người dùng thật; mở rộng scope; dùng KEK | Token ủy quyền TTL 2 phút, aud đơn |
| payment-svc | Unwrap DEK, ghi `payments` trong lease | Dùng KEK sau khi entry bị xóa và Vault token hết hạn | SR-12: thu hồi ≤ TTL; lease DB 15 phút |
| gateway / Kourier | Chặn, trì hoãn, đổi thứ tự request | Giả chữ ký RFC 9421, sửa body/header, phát lại (nonce) | Mất tính sẵn sàng, không mất toàn vẹn |
| Node wk-01 (root) | Lấy SVID mọi workload trên wk-01 (đọc socket Agent / RAM) | Lấy SVID của STS/Vault/Keycloak (ở wk-02); lấy KEK | Danh tính của các service trên wk-01 trong thời hạn TTL |
| SPIRE Server | Cấp SVID bất kỳ trong `nt2205.lab` trong thời gian CA còn hạn | Ký ngoài `nt2205.lab` (name constraints); ký Intermediate mới | Toàn trust domain: phải phát hành CA mới, xoay bundle |
| Vault | Dùng KEK, ký token STS, ký CA SPIRE mới | Lấy khóa Root | Nghiêm trọng nhất trong AWS: rotate mọi khóa, phát hành Intermediate mới |
| Tài khoản AWS / snapshot EBS | Đọc ổ đĩa, dừng/xóa máy | Đọc storage Vault khi chưa unseal; lấy khóa CA SPIRE (chỉ trong RAM); lấy Root | Xem [aws-trust-addendum.md](aws-trust-addendum.md) |
| Laptop quản trị | Mọi thứ (Root, unseal, SSH, IAM) | — | Ngoài phạm vi kiểm thử; giảm bằng PIN SoftHSM2, mã hóa ổ, MFA AWS |

## 9. Bootstrap trust anchor (F0) — thứ tự thực hiện ở GĐ1

1. Laptop: `softhsm2-util --init-token`; sinh khóa EC P-384 không xuất được; tự ký chứng chỉ Root qua PKCS#11 provider của OpenSSL 3.
2. Vault: `vault operator init -key-shares=5 -key-threshold=3`; mảnh unseal về laptop; thu hồi root token sau khi cấu hình xong.
3. Vault PKI: sinh CSR Intermediate (khóa nội bộ) → mang về laptop → Root ký với `pathlen:1` và name constraints `permitted;URI:nt2205.lab` → nạp lại chain vào Vault.
4. SPIRE Server: `UpstreamAuthority "vault"` (xác thực bằng Kubernetes auth của Vault), `KeyManager "memory"`, `ca_key_type = "ec-p256"`, `ca_ttl = "24h"`, `default_x509_svid_ttl = "1h"`, `default_jwt_svid_ttl = "5m"`.
5. Kiểm tra: `openssl verify -CAfile root.pem -untrusted vault-int.pem -untrusted spire-ca.pem svid.pem`.

## 10. Các phương án đã cân nhắc

| Quyết định | Chọn | Thay thế | Lý do |
|---|---|---|---|
| Thực thi mTLS | Python `trustkit` (py-spiffe / spiffe-helper + `ssl`) | Istio, Linkerd | Lộ rõ kiểm tra exact ID và PoP, phù hợp trọng tâm mật mã; mesh chỉ để so sánh trong báo cáo |
| Node attestation | `k8s_psat` | `aws_iid` (instance identity document ký bởi AWS, lấy qua IMDSv2) | Tin vào Kubernetes thay vì tin AWS; `aws_iid` chỉ làm phép so sánh và cần IMDS cho Agent (hostNetwork) |
| CA của workload | Vault PKI làm Intermediate cho SPIRE | step-ca; SPIRE tự ký; `UpstreamAuthority "disk"` | Root ngoại tuyến kiểm soát toàn bộ chain; `disk` là phương án dự phòng nếu tích hợp Vault quá khó |
| Unseal Vault | Shamir 3/5 thủ công | AWS KMS auto-unseal | Giữ quyền kiểm soát khóa gốc ngoài AWS; đổi lại phải unseal sau mỗi lần bật lab |
| Lưu khóa CA SPIRE | `KeyManager "memory"` | `disk` | Khóa không nằm trên EBS (giảm rủi ro snapshot); đổi lại CA mới sau mỗi lần restart |
| Delegation | STS Python tự viết (RFC 8693) | Keycloak Standard Token Exchange | Kiểm soát `act`, `cnf`, chính sách thu hẹp; Keycloak chỉ phát token gốc |
| Danh tính của máy | Không instance profile | IAM role cho EC2 | Không workload nào cần gọi API AWS; loại bỏ một nguồn credential |
| Truy cập quản trị | SSH (cp-01 làm jump host) | EC2 Instance Connect Endpoint; SSM Session Manager | SSM cần instance profile (trái nguyên tắc trên); EICE là phương án dự phòng khi có quyền IAM |

## 11. Liên kết

- SR: [04-requirements.md](04-requirements.md) · CR: [06-crypto-req.md](06-crypto-req.md) · Pha 7: [07-crypto-design.md](07-crypto-design.md)
- Ma trận truy vết: [traceability.csv](traceability.csv)
- Hạ tầng: [infra/main.tf](../../infra/main.tf) · Bằng chứng GĐ0: [evidence/](evidence/)
