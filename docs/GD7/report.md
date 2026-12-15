# Báo cáo cuối — Topic 26: Kiến trúc định danh mật mã và thiết lập tin cậy cho dịch vụ Serverless và Cloud-Native

**Cryptographic Service Identity & Trust Architecture for Serverless and Cloud-Native Systems** — triển khai tự host trên AWS EC2

Môn NT219/NT2205 — Cryptography · Mức cao học · Phiên bản GĐ7, 15/12/2026

Báo cáo theo cấu trúc mục 6 của *Cryptography and Applications Project Guideline* (12 mục và phụ lục). Mỗi mục tóm tắt lập luận và dẫn tới tài liệu chi tiết, mã nguồn, bằng chứng trong repo. Đường dẫn trong báo cáo đều tính từ thư mục gốc của repo.

---

## Tóm tắt

Đồ án xây dựng chuỗi tin cậy cho một ứng dụng đặt hàng gồm năm service:
- `order-svc`;
- `payment-svc`, serverless trên Knative;
- `report-svc`, service không có quyền, dùng làm đối chứng;
- `sts`;
- `gateway`.

Lab là cụm k3s trên ba EC2, tự host toàn bộ, không dùng dịch vụ định danh hay quản lý khóa managed của AWS. Chuỗi tin cậy đi theo các bước:
1. Root CA ECDSA P-384 ngoại tuyến trong SoftHSM2 trên laptop ký Intermediate trong Vault.
2. Intermediate có `pathlen:1` và name constraints `URI:nt2205.lab`.
3. Vault ký CA của SPIRE.
4. SPIRE cấp X.509-SVID (1 giờ) và JWT-SVID (5 phút) cho từng service sau khi attest node (`k8s_psat`) và workload (namespace, service account, digest image).

Trên nền danh tính đó, đồ án hiện thực các cơ chế sau, mỗi cơ chế có test âm tự động:
- mTLS TLS 1.3 kiểm **khớp chính xác** SPIFFE ID;
- chữ ký request RFC 9421 kèm JWT-SVID để giữ danh tính qua proxy kết thúc TLS;
- phân quyền OPA fail-closed có `policy_version`;
- ủy quyền RFC 8693 tách `sub`/`act`, thu hẹp `aud`/`scope`, TTL 120 s, gắn khóa actor (`cnf`);
- envelope encryption AES-256-GCM với KEK trong Vault Transit theo danh tính;
- credential DB động;
- audit chuỗi băm có điểm neo Ed25519.

Bộ tấn công AT-01…AT-15 chạy trên cả baseline P0 (API key tĩnh + tin theo IP) lẫn kiến trúc mới:
- **12/15** ca tấn công thành công trên P0;
- **98/98** ca tấn công bị chặn trên kiến trúc mới;
- **146/146** dòng khớp mong đợi về quyết định và mã lý do.

Ma trận truy vết 26 dòng được kiểm tự động với bằng chứng:
- **14/15** yêu cầu an toàn bắt buộc được kiểm chứng; SR-11 kiểm chứng một phần.
- Chi phí đo được: mTLS +0,38 ms (giữ kết nối), mTLS + JWT + OPA +5,7 ms, luồng ủy quyền đầy đủ +16,5 ms ở p50, cold start serverless +4,5 s.
- Đo thêm ở GĐ7: trustkit mặc định thương lượng trao đổi khóa lai `X25519MLKEM768`, tốn thêm 2,3 KB mỗi lần bắt tay.

Kết luận có phạm vi nằm ở §12.

---

## 1. Bài toán và phạm vi

### 1.1 Bài toán

Trong hệ thống cloud-native/serverless:
- một chức năng ổn định (logical service) chạy thành nhiều instance có vòng đời rất ngắn;
- một instance có thể sống vài giây;
- IP, node, pod thay đổi liên tục.

Kiến trúc tin theo IP/subnet hoặc dùng secret tĩnh dùng chung (baseline P0 của đồ án) có bốn lỗi gốc:
1. bất kỳ workload nào trong mạng "tin cậy" cũng gọi được tài nguyên;
2. một secret bị lộ là lộ quyền của mọi service;
3. không phân biệt được service tự hành động với service hành động thay người dùng;
4. audit chỉ thấy IP, không truy được về service sau autoscale.

Câu hỏi của đồ án: một instance ngắn hạn **chứng minh** nó thuộc service nào bằng cách nào? Trust được bootstrap từ đâu? Credential ngắn hạn được cấp, dùng, xoay, thu hồi ra sao? Danh tính đó dùng thế nào cho xác thực, phân quyền, ủy quyền, truy cập khóa/DB và bằng chứng kiểm toán?

### 1.2 Mục tiêu

Chứng minh 10 invariant của đặc tả bằng **bằng chứng kiểm thử**, không chỉ bằng mô tả:

| Invariant | Ý nghĩa | SR chính |
|---|---|---|
| I1 Identity over location | Không suy ra tin cậy từ IP/subnet/node | SR-01, SR-15 |
| I2 Service-instance binding | Instance chứng minh thuộc service trước khi nhận credential | SR-02, SR-04 |
| I3 Short-lived credentials | Không giữ credential/API key dài hạn | SR-03, SR-15 |
| I4 Proof of possession | Token/cert giá trị cao gắn với khóa | SR-05, SR-06 |
| I5 AuthN ≠ AuthZ | Đã xác thực vẫn phải được PDP cho phép | SR-07 |
| I6 Least privilege per service | Mỗi service policy/khóa riêng | SR-04, SR-08, SR-10 |
| I7 Explicit delegation | Tách subject/actor, thu hẹp quyền | SR-09 |
| I8 Rotation without outage | Xoay/thu hồi không cần sửa code hay phân phối secret | SR-11, SR-12 |
| I9 Cross-domain trust is explicit | Không tự động tin mọi issuer | SR-04, SR-16 (O) |
| I10 Evidence follows identity | Audit theo danh tính, credential, policy, key version | SR-06, SR-13 |

### 1.3 Phạm vi

- **Deployment profile:** P1 (Kubernetes + SPIFFE/SPIRE + OPA + KMS) tự host trên 3 EC2 (k3s). Runtime serverless là Knative Serving (scale-to-zero).
- **Track đã làm (mức cao học, 7 bắt buộc):** A (Host/IP vs Service Identity), B (Short-lived bootstrap), C (mTLS S2S), D (Layer-7 token + HTTP Signature), E (Authorization/ABAC), F (Delegation/Token Exchange), H (KMS/Envelope, gộp G Secretless). **Track J** (PQC transport) làm ở dạng rút gọn ở GĐ7. **Track I** (federation) không làm.
- **Ngoài phạm vi:**
  - hạ tầng AWS (chỉ là VM; các giả định ở §2.4);
  - tính sẵn sàng cao;
  - hiệu năng ở quy mô production;
  - side-channel phần cứng;
  - kẻ tấn công có root trên node, chiếm SPIRE Server/Vault hoặc laptop quản trị. Những trường hợp này chỉ được phân tích độ nhạy (§11.6), không kiểm thử.

### 1.4 Phương pháp

Đi đúng vòng đời 10 pha của guideline: hệ thống → tài sản → đe dọa → SR → kiến trúc → CR → cơ chế → hiện thực → kiểm thử đối kháng → đánh giá. Mỗi pha có artifact cố định trong repo (Phụ lục F).

Pha 9 không dồn về cuối: mỗi track viết test âm ngay khi hiện thực (GĐ2–GĐ5). GĐ6 chạy lại toàn bộ bộ tấn công trên cả P0 và kiến trúc mới.

---

## 2. Phân tích hệ thống và tin cậy (Pha 1, A1)

### 2.1 Ontology

`Service ≠ Workload Instance ≠ Host` được hiện thực như sau:

| Thực thể | Trong lab | Danh tính / thuộc tính |
|---|---|---|
| Logical Service | order-svc, payment-svc, report-svc, sts, gateway | SPIFFE ID `spiffe://nt2205.lab/ns/<ns>/sa/<sa>`, ổn định qua mọi instance |
| Workload Instance | pod / revision Knative | Không có danh tính riêng. Nhận SVID của service sau attestation; mỗi instance một serial, một khóa |
| Host / Node | cp-01, wk-01, wk-02 | ID node SPIRE `…/spire/agent/k8s_psat/nt2205/<node-uid>`; không có quyền ứng dụng |
| Human | người dùng realm `nt2205` (alice, bob) | `sub` Keycloak, tenant |
| Trust Domain | `nt2205.lab` (duy nhất) | trust anchor = Root CA ngoại tuyến |
| Identity Authority | SPIRE Server (+ Vault PKI phía trên) | CA 24 h, chỉ trong RAM |
| Policy Authority | OPA | `policy_version` 1.0.0 |
| KMS | Vault Transit | `key_name` + `key_version` |
| Resource | PostgreSQL `shop.payments`, khóa `payments-kek` | tenant, phân loại |

Bằng chứng thực nghiệm của ontology là [evidence/D1_service_ontology.csv](../../evidence/D1_service_ontology.csv), dựng ở GĐ7 từ D2: **35 instance** của 5 service, chạy trên 3 node với 35 IP khác nhau. Mỗi service chỉ có **một** SPIFFE ID. Ví dụ order-svc có 15 instance trên 2 node, 15 IP, 18 serial SVID, 1 SPIFFE ID.

### 2.2 Kiến trúc và luồng dữ liệu

```mermaid
flowchart LR
  subgraph LAPTOP["TB0 · Laptop quản trị (ngoài AWS)"]
    ROOT["Root CA P-384<br/>SoftHSM2"]
    SH["5 mảnh unseal (ngưỡng 3)"]
  end
  subgraph AWS["TB1 · AWS VPC 10.20.0.0/16"]
    subgraph CP["cp-01"]
      SS["SPIRE Server (CA 24h, RAM)"]
      OIDC["OIDC Discovery (JWKS)"]
    end
    subgraph WK1["wk-01 · ứng dụng"]
      GW["gateway (edge)"]
      KOU["Kourier/activator (HTTP)"]
      ORD["order-svc"]
      PAY["payment-svc (Knative)"]
      REP["report-svc"]
      ROG["pod rogue"]
    end
    subgraph WK2["wk-02 · bảo mật"]
      V["Vault: PKI Int, Transit, DB, JWT auth"]
      KC["Keycloak"]
      STS["sts (RFC 8693)"]
      OPA["OPA"]
      PG[("PostgreSQL")]
    end
  end
  ROOT -. "ký Intermediate (F0)" .-> V
  SH -. "unseal" .-> V
  V -- "ký CA SPIRE" --> SS
  SS -- "SVID qua Agent/CSI (F3–F4)" --> ORD & PAY & REP & GW & STS
  GW -- "mTLS (F5–F6)" --> ORD
  ORD -- "mTLS + JWT-SVID (F8)" --> STS
  ORD -- "mTLS + token ủy quyền" --> PAY
  ORD -- "RFC 9421 qua proxy" --> GW --> KOU --> PAY
  ORD & PAY & REP & STS -- "PEP→PDP (F7)" --> OPA
  PAY -- "JWT-SVID → Transit/DB creds (F9–F10)" --> V
  PAY -- "user động, TLS" --> PG
  ROG -. "AT-01/AT-15: bị chặn" .-> PAY
```

Ánh xạ các luồng F0–F14 của đặc tả vào hiện thực:

| Luồng | Hiện thực | Bằng chứng |
|---|---|---|
| F0 Bootstrap trust domain | Root ngoại tuyến → Vault Int (`pathlen:1`, name constraints) → CA SPIRE (`pathlen:0`) | GĐ1 pki-chain, GĐ2 identity-verify |
| F1 Deploy | `ClusterSPIFFEID` theo ns + SA (+ digest image) trong Git | `platform/identities/` |
| F2 Scale | Deployment / Knative revision; image không chứa secret | AT-14, D1 |
| F3 Attest | `k8s_psat` (node) + `k8s` (workload; kubelet kiểm bằng `apiServerCA`) | AT-02 |
| F4 Issue/refresh | X.509-SVID 1 h xoay ở ~0,46 TTL; JWT-SVID 5 phút | D2 |
| F5–F6 Gọi và xác thực | mTLS exact ID; RFC 9421 + JWT-SVID qua proxy | D3, AT-01…07 |
| F7 Phân quyền | PEP → OPA, fail-closed | D4, AT-08/09 |
| F8 Ủy quyền | Keycloak → sts RFC 8693 → payment-svc | D5, AT-10/11 |
| F9–F10 Khóa và secret | Vault JWT auth bằng JWT-SVID; Transit wrap/unwrap; DB creds động | D6, AT-12 |
| F11 Xoay vòng | SVID nạp nóng; KEK rotate + rewrap | D2, GĐ5 ROT |
| F12 Instance tắt | Token Vault `revoke-self` → lease DB bị thu hồi; khóa chỉ trong RAM/memfd | GĐ5 |
| F13 Thu hồi | Xóa ClusterSPIFFEID → Agent ngừng cấp → deny ≤ TTL | AT-13 |
| F14 Pháp y | `trace_id` + chuỗi băm + Vault audit | D4–D6, AT-AUD |

### 2.3 Ranh giới tin cậy

| Ranh giới | Mô tả | Control |
|---|---|---|
| TB0 Laptop ↔ AWS | Trust anchor và mảnh unseal nằm ngoài AWS | Root ngoại tuyến, unseal thủ công |
| TB1 Internet ↔ VPC | Chỉ 22/tcp từ IP quản trị | Security group, SSH tunnel |
| TB2 Node ↔ cụm | Node chỉ có danh tính sau `k8s_psat` | SPIRE node attestation |
| TB3 Pod ↔ Workload API | Pod chỉ nhận SVID được đăng ký cho nó | Workload attestation |
| TB4 Service ↔ service | Không tin mạng cụm | mTLS exact ID; RFC 9421 |
| TB5 Service ↔ tài nguyên | Đã xác thực chưa đủ | OPA, Vault policy, role DB |
| TB6 Người dùng ↔ service | Quyền người dùng không tự lan theo chuỗi gọi | Keycloak + sts |
| TB7 Workload ↔ AWS | Workload không dùng danh tính của máy | IMDSv2 hop 1, không instance profile, cấm hostNetwork |

Bề mặt do kẻ tấn công điều khiển:
- pod trong ns `rogue` (mọi cổng trong cụm đều tới được);
- một service hợp lệ bị lạm dụng (report-svc);
- proxy/gateway;
- repo, image, snapshot EBS;
- token và request bắt được.

### 2.4 Giả định và mô hình tin cậy hình thức

Giả định ([docs/GD0/aws-trust-addendum.md](../GD0/aws-trust-addendum.md)):
- A-AWS-1: hypervisor cách ly đúng;
- A-AWS-2: tài khoản AWS được bảo vệ;
- A-AWS-3: security group được thực thi đúng;
- A-AWS-4: Amazon Time Sync đúng;
- A-LAB-1: laptop quản trị an toàn;
- A-LAB-2: kernel node, SPIRE Server, Vault không bị chiếm khi chạy test.

Quyết định cho phép, theo đặc tả §9:

```
Accept_TLS(peer)  = ChainTo(peer.cert, Root_nt2205) ∧ Valid(peer.cert, now±30s) ∧ |URI_SAN| = 1
                    ∧ URI_SAN ∈ Registry.expected(route)                          (trustkit.tls)
Accept_L7(req)    = Accept_TLS(Workload-Certificate) ∧ VerifySig_RFC9421(req, cert.pub)
                    ∧ Fresh(created, nonce) ∧ Digest(body) ∧ JWT.sub = URI_SAN ∧ JWT.aud = self
Permit(req)       = Authenticated(caller) ∧ OPA(caller, subject, actor, resource, action, tenant) = allow
                    ∧ FreshCredential                                              (fail-closed)
Delegated(tok)    = tok.iss = sts ∧ tok.aud = self ∧ tok.act.sub = caller ∧ cnf.x5t#S256 = H(caller.cert)
                    ∧ Scope(tok) ⊆ Scope(user) ∧ exp − iat ≤ 120 s ∧ jti chưa dùng
UseKey(svc, k)    = VaultLogin(JWT-SVID, bound_subject = svc) ∧ k ∈ Policy(svc)
```

Mỗi vế là một điểm kiểm có mã lý do riêng trong log và có test âm. Ảnh hưởng của việc đổi giả định (A-LAB-2 sai, đổi `k8s_psat` sang `aws_iid`, chiếm tài khoản AWS) phân tích ở §11.6.

---

## 3. Xác định tài sản (Pha 2, A2)

| Tài sản | Vị trí | Giá trị / hậu quả khi lộ | Bảo vệ |
|---|---|---|---|
| Khóa Root CA (P-384) | SoftHSM2 trên laptop | Cao nhất: ký mọi Intermediate → toàn trust domain | Không xuất được, PIN, ngoại tuyến |
| Khóa Vault PKI Intermediate (P-256) | Storage Vault (wk-02) | Ký CA SPIRE → mọi SVID trong `nt2205.lab` | Barrier, name constraints, `pathlen:1` |
| Khóa CA SPIRE (P-256, 24 h) | RAM SPIRE Server | Ký SVID trong 24 h | KeyManager `memory` (không lên đĩa) |
| Khóa ký JWT-SVID | RAM SPIRE Server | Giả JWT-SVID → đăng nhập Vault như service bất kỳ | RAM, JWKS công bố |
| Khóa X.509-SVID mỗi instance | RAM Agent + workload (memfd) | Mạo danh một service ≤ TTL | TTL 1 h, sinh tại node |
| `payments-kek` (AES-256-GCM96, derived) | Vault Transit | Giải mọi DEK thanh toán | Không xuất được, policy theo SPIFFE ID, có version |
| DEK mỗi bản ghi | RAM payment-svc khi dùng; DB dạng wrap | Lộ một bản ghi | Mỗi bản ghi một DEK |
| `sts-signing` (ECDSA P-256) | Vault Transit | Phát token ủy quyền giả | Không xuất được |
| `audit-anchor-<svc>` (Ed25519) | Vault Transit | Giả điểm neo audit của service đó | Mỗi service một khóa |
| Khóa realm Keycloak | DB Keycloak | Giả token người dùng | wk-02 |
| Credential DB động | Vault + RAM service | Truy cập bảng theo nhóm quyền ≤ 15 phút | Lease, `VALID UNTIL` |
| Mảnh unseal (5, ngưỡng 3) + passphrase | Laptop | Mở storage Vault | Mã hóa từng file, ngoài AWS |
| Trust bundle, registry, policy Rego | Workload API, ConfigMap, OPA | Đổi = đổi ai được tin/làm gì | Git, `policy_version` |
| Trạng thái giao thức: cache nonce, `jti`, chuỗi băm | RAM / PostgreSQL / Loki | Phát lại, xóa dấu vết | Cửa sổ thời gian, UNIQUE, điểm neo ký |
| Dữ liệu thanh toán | PostgreSQL | Bí mật + toàn vẹn | Envelope + AAD |
| Credential IAM, khóa SSH, Terraform state | Laptop | Hạ tầng | Ngoài repo |

**Phụ thuộc dây chuyền** (yêu cầu cao học):
- Laptop → Root + unseal → mọi thứ.
- Vault đang unseal → KEK, sts-signing, CA SPIRE mới.
- SPIRE Server → mọi SVID → (qua JWT-SVID) mọi role Vault.
- Đĩa cp-01 (khóa CA k3s, khóa ký SA token) → giả projected SA token → node attestation `k8s_psat`.
- Tài khoản AWS lúc Vault sealed → chỉ dữ liệu đã mã hóa.

Ưu tiên bảo vệ: Root > Vault > SPIRE Server > node > service.

---

## 4. Mô hình đe dọa và kẻ tấn công (Pha 3, A3)

### 4.1 Năng lực kẻ tấn công

| ID | Kẻ tấn công | Năng lực | Trong phạm vi kiểm thử |
|---|---|---|---|
| AC-1 | Pod trong cụm (ns `rogue`) | Gửi/nhận mọi gói tới mọi pod; tự dựng CA; tạo pod với SA/nhãn tùy ý trong ns được phép | ✓ (AT-01/02/03/15) |
| AC-2 | Service hợp lệ bị lạm dụng (report-svc) | Có SVID hợp lệ của chính nó, gọi được Workload API, Vault, OPA | ✓ (AT-04/08/12) |
| AC-3 | Proxy/gateway bị chiếm | Đọc, sửa, chèn, xóa, trì hoãn, phát lại request qua nó | ✓ (AT-06/07) |
| AC-4 | Kẻ đánh cắp token/request | Có bản sao JWT-SVID, token người dùng, token ủy quyền, request đã ký | ✓ (AT-06/10/11) |
| AC-5 | Kẻ đọc lưu trữ | Đọc repo, lịch sử git, image, biến môi trường; snapshot EBS; quyền superuser DB | ✓ (AT-12b/14, CHK-EBS) |
| AC-6 | order-svc bị chiếm | Gọi sts/payment-svc với danh tính của nó | ✓ (AT-11) |
| AC-7 | Gây sự cố | Tắt OPA, SPIRE Agent, SPIRE Server; xóa entry | ✓ (AT-09/05/13, SD) |
| AC-8 | Root trên node / chiếm SPIRE Server / Vault / laptop | Đọc RAM, socket Agent, ký tùy ý | ✗, phân tích độ nhạy (§11.6) |
| AC-9 | Lượng tử (tương lai) | Shor phá ECDH/ECDSA; ghi lưu lượng hôm nay | ✗, Track J đo phía phòng thủ |

### 4.2 Mối đe dọa

T-01…T-14 tóm tắt từ mục 12 của đặc tả. T-15…T-17 là phần bổ sung do chạy trên AWS. T-18, T-19 là tùy chọn. Đầy đủ ở [docs/GD0/04-requirements.md](../GD0/04-requirements.md) §1.

| ID | Mối đe dọa | Kẻ tấn công | Ưu tiên | Lý do ưu tiên |
|---|---|---|---|---|
| T-01 | Tin ngầm theo IP/subnet | AC-1 | Cao | Lỗi gốc của P0; dễ khai thác |
| T-02 | Mạo danh bằng SA của service khác | AC-1 | Cao | Phá ràng buộc service–instance |
| T-03 | Chứng chỉ do CA lạ ký đúng định dạng SPIFFE | AC-1 | Cao | Thường gặp khi chỉ kiểm định dạng |
| T-04 | SVID hợp lệ giả service khác | AC-2 | Cao | Lỗi "chỉ kiểm CA" |
| T-05 | Dùng lại credential hết hạn | AC-4 | TB | |
| T-06 | Đánh cắp bearer token, phát lại | AC-4 | Cao | JWT là bearer |
| T-07 | Proxy sửa request / mất danh tính đầu cuối | AC-3 | Cao | Knative có chuỗi proxy HTTP |
| T-08 | Đã xác thực nhưng vượt quyền | AC-2 | Cao | AuthN ≠ AuthZ |
| T-09 | PDP chết → mặc định cho phép | AC-7 | TB | |
| T-10 | Khuếch đại quyền qua ủy quyền | AC-4, AC-6 | Cao | Forward token là lỗi phổ biến |
| T-11 | Chính sách khóa quá rộng | AC-2 | Cao | Dữ liệu thanh toán |
| T-12 | Secret tĩnh trong image/env/repo | AC-5 | Cao | P0 có |
| T-13 | Danh tính lộ không thu hồi kịp | AC-7 | TB | SPIFFE không có CRL |
| T-14 | Audit chỉ theo IP / bị sửa | AC-5 | TB | |
| T-15 | Pod lạm dụng IMDS | AC-1 | TB | Đặc thù EC2 |
| T-16 | Chiếm tài khoản AWS / đọc snapshot EBS | AC-5 | TB | |
| T-17 | Lộ Root/Intermediate/unseal | AC-8 | Thấp (khả năng) / Rất cao (ảnh hưởng) | |
| T-18 | (O) Tin ngầm issuer trust domain khác | — | — | Track I |
| T-19 | (O) Thu trước, giải mã sau | AC-9 | Dài hạn | Track J |

### 4.3 Mô hình thay thế

- **Cổ điển và lượng tử.**
  - Xác thực (chữ ký ngắn hạn) chỉ gặp rủi ro khi máy tính lượng tử tồn tại *lúc* phiên đang chạy.
  - Bí mật của transport có rủi ro SNDL (T-19). Vì vậy Track J đo trao đổi khóa lai, không đo chữ ký lai.
  - Dữ liệu lưu trữ dùng AES-256, chỉ chịu Grover (còn khoảng 128 bit).
- **`k8s_psat` và `aws_iid`.** Nếu node attestation dựa vào instance identity document của AWS, T-15 trở nên nặng hơn: lộ IID tương đương mạo danh node. Đây là lý do giữ `k8s_psat` và chặn IMDS (§11.6).

---

## 5. Yêu cầu an toàn (Pha 4, A4)

17 SR có tiêu chí kiểm chứng: 15 bắt buộc, 2 tùy chọn. Bản đầy đủ ở [docs/GD0/04-requirements.md](../GD0/04-requirements.md).

| SR | Yêu cầu (rút gọn) | Threat | Tiêu chí kiểm chứng |
|---|---|---|---|
| SR-01 | Mọi request mang credential workload hợp lệ; không quyết định nào dùng IP/subnet/node | T-01 | Pod không SVID bị từ chối ở handshake; code/policy không có điều kiện IP |
| SR-02 | SVID chỉ cấp khi bằng chứng runtime khớp entry; node attest trước | T-02 | Sai SA/image/ns → không SVID |
| SR-03 | Không credential dài hạn; TTL: X.509 1 h, JWT 5 phút, token ủy quyền 2 phút, lease DB 15 phút, token Vault 10 phút | T-05, T-12 | gitleaks 0; TTL đo được |
| SR-04 | mTLS TLS 1.3 hai chiều; chain về bundle, thời hạn, **khớp chính xác** SPIFFE ID | T-03, T-04 | CA lạ / sai ID / sai trust domain / hết hạn bị từ chối trước dữ liệu ứng dụng |
| SR-05 | Credential lớp ứng dụng có PoP; chống phát lại | T-06 | JWT đánh cắp từ pod khác, nonce lặp bị từ chối |
| SR-06 | Danh tính và toàn vẹn request bảo toàn qua proxy | T-07 | Sửa body/X-User → từ chối |
| SR-07 | PEP hỏi PDP mọi request; fail-closed; `policy_version` + lý do | T-08, T-09 | report-svc bị Deny; tắt OPA → 100 % từ chối |
| SR-08 | Mỗi service danh tính, policy, role DB, quyền khóa riêng | T-08, T-11 | Thử chéo quyền bị từ chối |
| SR-09 | Token downstream: `sub`≠`act`, `aud` đơn, scope ⊆ gốc, TTL ≤ 2 phút, gắn khóa actor | T-10 | Forward token, scope rộng, aud sai, token từ pod khác bị từ chối |
| SR-10 | Envelope encryption; chỉ payment-svc dùng KEK; ciphertext gắn ngữ cảnh | T-11, T-16 | report-svc → 403; hoán đổi ciphertext → giải mã thất bại |
| SR-11 | Xoay credential/khóa không gián đoạn | T-05, T-13 | Dưới tải k6, SVID đổi serial mà lỗi = 0; KEK rotate, bản ghi cũ đọc được |
| SR-12 | Thu hồi ≤ TTL SVID (≤ 5 phút khi diễn tập) | T-13 | revocation-to-deny |
| SR-13 | Audit truy vết về danh tính, chống sửa | T-14 | Tái dựng chuỗi user → KEK; sửa bản ghi → phát hiện |
| SR-14 | Root không lên AWS, không xuất được; Intermediate giới hạn; unseal 3/5 ngoài AWS | T-16, T-17 | openssl verify, kiểm extension, quét đĩa |
| SR-15 | Workload không lấy được credential/IID từ IMDS | T-15 | Pod không lấy được token IMDSv2 |
| SR-16 | (O) Federation tường minh | T-18 | Issuer lạ / trùng namespace / sai aud bị từ chối |
| SR-17 | (O) Trao đổi khóa lai; chỉ claim PQC ở lớp đã đo | T-19 | Handshake `X25519MLKEM768`, byte, độ trễ |

---

## 6. Kiến trúc bảo mật (Pha 5, A5)

Chi tiết ở [docs/GD0/05-architecture.md](../GD0/05-architecture.md).

### 6.1 Thiết lập và xác thực danh tính (B0–B5)

| Bước | Hiện thực | Kiểm tra |
|---|---|---|
| B0 Platform enrollment | Root (laptop) ký Intermediate trong Vault; SPIRE `UpstreamAuthority "vault"` (Kubernetes auth, policy chỉ ký CA); bundle phát qua Workload API và OIDC Discovery | `openssl verify` chain 4 tầng |
| B1 Instance start | kubelet/Knative tạo pod với SA định trước | — |
| B2 Attestation | Node `k8s_psat` (TokenReview); workload: Agent hỏi kubelet (ns, sa, image), kubelet được kiểm bằng `apiServerCA` | AT-02 |
| B3 Issuance | Agent sinh cặp khóa; Server ký X.509-SVID (1 URI SAN) và JWT-SVID | D2 |
| B4 Use | mTLS / RFC 9421 / JWT-SVID → Vault | AT-01…07 |
| B5 Authorization | PEP → OPA; Vault policy; sts policy | AT-08…12 |

### 6.2 Hai lớp xác thực

- **Transport (Track C):** mTLS TLS 1.3 bằng X.509-SVID, hiện thực trong Python (`trustkit`), không dùng service mesh. Nhờ vậy logic kiểm exact ID, trust bundle, hạn chứng chỉ lộ rõ và kiểm thử được ở mức mã.
- **Ứng dụng (Track D):** đường order-svc → gateway → Kourier → activator → queue-proxy → payment-svc có proxy kết thúc TLS. Ở đường này, bên gọi ký request theo RFC 9421 bằng khóa X.509-SVID, kèm JWT-SVID (`aud` = bên nhận) và chứng chỉ. Bên nhận kiểm cả ba và ràng buộc `JWT.sub = URI SAN`. Nhờ đó bearer JWT bị đánh cắp mà không có khóa thì vô dụng.

### 6.3 Phân quyền và ủy quyền

- **Xác thực ≠ phân quyền.** Từ GĐ4, listener chấp nhận mọi workload *đã đăng ký* (exact ID). Quyền gọi do OPA quyết định với input `{caller_spiffe_id, subject, actor, resource, action, tenant, context}`. Mỗi quyết định có `reason`, `rule`, `policy_version`.
- **Ủy quyền.** order-svc đổi token Keycloak của người dùng ở sts (RFC 8693) và nhận token mới:
  - `sub` = user, `act.sub` = order-svc;
  - `aud` = payment-svc, scope thu hẹp;
  - TTL 120 s, `cnf.x5t#S256` = thumbprint SVID của order-svc;
  - chữ ký ES256 bằng Vault Transit.

  Token người dùng không bao giờ được chuyển tới payment-svc.

### 6.4 Kiến trúc quản lý khóa

| Khóa | Sinh | Lưu | Xoay | Thu hồi / hủy |
|---|---|---|---|---|
| Root P-384 | trong SoftHSM2 | token, không xuất được | 10 năm | hủy token sau đồ án |
| Intermediate P-256 | trong Vault (CSR) | storage Vault | 1 năm, Root ký lại | Intermediate mới, cập nhật bundle |
| CA SPIRE P-256 | SPIRE Server | **RAM** | 24 h, chuẩn bị ở 1/2 | mất khi restart, CA cũ còn trong bundle tới hạn |
| X.509-SVID P-256 | Agent trên node | RAM Agent + memfd workload | 1 h, xoay ở ~1/2 | xóa entry → không gia hạn |
| `payments-kek` | Transit | Vault | `make rotate-kek` + rewrap | `min_decryption_version` (crypto-shred) |
| DEK | payment-svc (CSPRNG) | DB dạng wrap | mỗi bản ghi | rotate KEK |
| `sts-signing`, `audit-anchor-<svc>` | Transit | Vault | theo đợt | JWKS bỏ version cũ |
| Credential DB | Vault DB engine | Vault + RAM | lease 15 phút | `lease revoke` → DROP ROLE |
| Mảnh unseal | `operator init` | laptop, mã hóa từng file | rekey khi nghi lộ | — |

### 6.5 Vị trí control và cô lập thiệt hại

Tách node là quyết định bảo mật:
- SPIRE Agent cấp SVID cho mọi workload trên node của nó;
- vì vậy Vault, sts, Keycloak, OPA, PostgreSQL đặt trên wk-02 (taint `nt2205.lab/role=security`), tách khỏi workload ứng dụng và pod `rogue` trên wk-01.

| Thành phần bị chiếm | Làm được | Không làm được |
|---|---|---|
| Pod `rogue` | Gửi lưu lượng | Nhận SVID, vượt mTLS, lấy IMDS (chỉ còn DoS) |
| report-svc | Dùng SVID của nó | `POST /payments`, giả order-svc, dùng `payments-kek` |
| order-svc | Gọi payment-svc với danh tính của nó | Tạo token ủy quyền khi không có người dùng; mở rộng scope; dùng KEK |
| gateway / Kourier | Chặn, trì hoãn | Giả chữ ký, sửa body/header, phát lại |
| SPIRE Server | SVID bất kỳ trong `nt2205.lab` | Ký ngoài `nt2205.lab` (name constraints) |
| Vault | KEK, token sts, CA SPIRE mới | Lấy khóa Root |

### 6.6 Phương án đã cân nhắc

| Quyết định | Chọn | Thay thế | Lý do |
|---|---|---|---|
| Thực thi mTLS | trustkit Python | Istio/Linkerd | Lộ rõ kiểm exact ID, PoP; mesh chỉ để so sánh |
| Node attestation | `k8s_psat` | `aws_iid` | Không biến AWS thành nguồn bằng chứng danh tính |
| CA workload | Vault PKI làm Intermediate cho SPIRE | step-ca, SPIRE tự ký | Root ngoại tuyến kiểm soát toàn chain |
| Unseal | Shamir 3/5 thủ công | AWS KMS auto-unseal | Khóa gốc ngoài AWS |
| Khóa CA SPIRE | `memory` | `disk` | Snapshot EBS không chứa khóa |
| Ủy quyền | sts tự viết | Keycloak Token Exchange | Kiểm soát `act`, `cnf`, chính sách thu hẹp |
| Danh tính máy | Không instance profile | IAM role cho EC2 | Không workload nào cần API AWS |

---

## 7. Yêu cầu mật mã (Pha 6, A6)

Mức an toàn mục tiêu: ≥ 128 bit cổ điển cho khóa vận hành, khoảng 192 bit cho Root (sống 10 năm). Không tuyên bố hậu lượng tử, trừ trao đổi khóa transport đã đo (CR-17). Đầy đủ ở [docs/GD0/06-crypto-req.md](../GD0/06-crypto-req.md).

| CR | Tính chất | Khái niệm hình thức | SR |
|---|---|---|---|
| CR-01 | Kênh S2S: xác thực thực thể hai chiều, AKE có PFS, bản ghi AEAD, không hạ cấp | AKE + PFS; IND-CCA + INT-CTXT | SR-01, 04 |
| CR-02 | Path validation về đúng bundle, thời hạn, đúng một URI SAN khớp chính xác | Identity binding | SR-04 |
| CR-03 | Credential do authority ký, không giả được; khóa SVID sinh tại node; tách khóa theo tầng | EUF-CMA; key separation | SR-02, 03, 14 |
| CR-04 | Hạn nhúng trong credential và bị kiểm; lệch đồng hồ ≤ 30 s | — | SR-03, 12 |
| CR-05 | Kiểm token: chỉ thuật toán cho phép, `iss`, `aud` chính xác, `exp`, `kid` từ JWKS tin cậy; chặn `alg=none`/HS* | EUF-CMA; chống algorithm confusion | SR-05, 09 |
| CR-06 | Request ký bằng khóa gắn danh tính, phủ thành phần quan trọng, kèm `created`/nonce | PoP; freshness (nonce ≥ 128 bit, cửa sổ ≤ 60 s) | SR-05, 06 |
| CR-07 | Body gắn chữ ký qua hàm băm chống va chạm | Collision resistance | SR-06 |
| CR-08 | Token ủy quyền: khóa STS không xuất được, `sub`≠`act`, `aud` đơn, scope hẹp, `exp` ngắn, `jti`, `cnf` | Sender-constrained (RFC 8705) | SR-09 |
| CR-09 | Dữ liệu lưu trữ AEAD với AAD theo bản ghi; DEK mỗi bản ghi; KEK qua KMS theo danh tính; nonce không lặp | AEAD; key wrapping | SR-10 |
| CR-10 | Tách khóa theo mục đích và service | Key separation | SR-08, 10 |
| CR-11 | Xoay vòng có chồng lấp; KEK có version, rewrap không lộ DEK | Crypto-period | SR-11 |
| CR-12 | Audit: chuỗi băm + điểm neo ký bằng khóa không xuất được | Second-preimage; EUF-CMA | SR-13 |
| CR-13 | Root trong PKCS#11, ngoại tuyến; Intermediate có `pathLen` + name constraints | 192 bit; giới hạn phạm vi ký | SR-14 |
| CR-14 | Mọi khóa/nonce/jti/DEK từ CSPRNG; không tự viết primitive | — | tất cả |
| CR-15 | Khóa gốc Vault chia Shamir 3/5 | An toàn thông tin | SR-14 |
| CR-16 | (O) Bundle ngoài pin tường minh | Identity binding liên miền | SR-16 |
| CR-17 | (O) Trao đổi khóa lai X25519 + ML-KEM-768 | Hybrid KEM (an toàn nếu một thành phần an toàn) | SR-17 |

SR-07 và SR-15 không có CR: chúng là yêu cầu kiểm soát truy cập và cấu hình. Ràng buộc vận hành:
- SPIRE không cấp SVID Ed25519;
- Python `ssl` không có callback kiểm chứng chỉ trong lúc bắt tay;
- đồng hồ đồng bộ qua Amazon Time Sync.

---

## 8. Thiết kế mật mã và lựa chọn cơ chế (Pha 7, A7)

Chi tiết ở [docs/GD0/07-crypto-design.md](../GD0/07-crypto-design.md).

### 8.1 Cơ chế và tham số

| # | Cơ chế | Thuật toán / tham số | TTL | CR |
|---|---|---|---|---|
| M1 | Root CA | ECDSA P-384, `ecdsa-with-SHA384` | 10 năm | CR-03, 13 |
| M2 | Intermediate | ECDSA P-256; `pathlen:1`; `nameConstraints=critical,permitted;URI:nt2205.lab` | 1 năm | CR-03, 13 |
| M3 | CA SPIRE | ECDSA P-256, `pathlen:0`, KeyManager memory | 24 h | CR-03, 11 |
| M4 | X.509-SVID | ECDSA P-256 / SHA-256, đúng 1 URI SAN, EKU server+client | 1 h, xoay ~1/2 | CR-03, 04, 11 |
| M5 | mTLS | TLS 1.3 only; AES-GCM/ChaCha20-Poly1305; `ecdsa_secp256r1_sha256`; nhóm: mặc định OpenSSL 3.5.9 (đo được: `X25519MLKEM768`, §8.4) | phiên | CR-01, 02 |
| M6 | JWT-SVID | ES256; `aud` đơn; `exp` | 5 phút | CR-05 |
| M7 | RFC 9421 | `ecdsa-p256-sha256` bằng khóa SVID; `created`, `expires = +60 s`, nonce 128 bit, `tag` | mỗi request | CR-06 |
| M8 | Content-Digest (RFC 9530) | SHA-256 | mỗi request | CR-07 |
| M9 | Token ủy quyền | ES256 qua Transit `sts-signing` (`marshaling_algorithm=jws`); `typ=nt2205-delegation+jwt`; `cnf.x5t#S256` | 120 s | CR-05, 08 |
| M10 | Token người dùng | ES256 (realm Keycloak) | 5 phút | CR-05 |
| M11 | Envelope | DEK AES-256-GCM, nonce 96 bit ngẫu nhiên, tag 128 bit, AAD = `nt2205/payments/v1|tenant|payment_id`; KEK Transit `aes256-gcm96` **derived** (context = AAD) | DEK/bản ghi | CR-09, 10, 11 |
| M12 | Audit | `h_i = SHA-256(h_{i−1} ‖ JCS(rec_i))`; điểm neo Ed25519 mỗi 100 bản ghi / 60 s | liên tục | CR-12 |
| M13 | Unseal | Shamir 5/3 | — | CR-15 |
| M14 | Credential DB | Vault DB engine, mật khẩu 32 ký tự CSPRNG, TLS `verify-full` | 15 phút | CR-04, 14 |
| M15 | Ngẫu nhiên | `secrets`, `os.urandom`, `AESGCM.generate_key` | — | CR-14 |
| M16 | (O) Federation | `federatesWith` | — | CR-16 (chưa làm) |
| M17 | (O) Hybrid KEM | `X25519MLKEM768` | phiên | CR-17 |

### 8.2 Cây khóa và tách khóa

```mermaid
flowchart TD
  R["Root P-384 · SoftHSM2"] -->|"pathlen:1, URI:nt2205.lab"| I["Vault Intermediate P-256"]
  I -->|"pathlen:0"| S["CA SPIRE P-256 · RAM · 24h"]
  S --> X["X.509-SVID mỗi instance · 1h"]
  SJ["Khóa JWT SPIRE · RAM"] --> J["JWT-SVID · 5 phút"]
  U["Khóa gốc Vault"] -->|"Shamir 3/5"| SH["mảnh unseal · laptop"]
  U --> B["Barrier"] --> K1["payments-kek (derived)"] -->|"HKDF(context)"| KC["khóa con / bản ghi"] -->|"wrap"| D["DEK"]
  B --> K2["sts-signing"] --> T["token ủy quyền · 120 s"]
  B --> K3["audit-anchor-‹svc› ×5"]
  X -. "cnf x5t#S256" .-> T
```

Không khóa nào được dẫn xuất bởi ứng dụng. Khóa con KEK do Transit dẫn xuất bằng HKDF-SHA256 theo context. Tách khóa (CR-10) đạt bằng cách mỗi mục đích một khóa và mỗi service một danh tính, rồi Vault policy ràng buộc ai dùng khóa nào. Khóa `audit-anchor` được tách theo từng service (GĐ5) để service này không ký điểm neo thay service khác.

### 8.3 Kết hợp primitive

| Kết hợp | Rủi ro nếu sai | Xử lý |
|---|---|---|
| Một khóa SVID cho TLS 1.3 và RFC 9421 | Khóa đa giao thức | Signature base khác cấu trúc (TLS 1.3 có tiền tố ngữ cảnh 64 byte 0x20 + nhãn); chấp nhận và ghi R-14 |
| JWT-SVID (bearer) + RFC 9421 | Phát lại bearer | JWT chỉ hợp lệ khi `sub` = URI SAN của cert ký request |
| Token ủy quyền + mTLS | Token bị đánh cắp | `cnf.x5t#S256` buộc phải có khóa của order-svc |
| AES-GCM (DEK) + Transit | wDEK hoán đổi giữa bản ghi | AAD ở lớp DEK + context ở lớp KEK |
| Chuỗi băm + chữ ký điểm neo | Ký từng bản ghi quá tốn | Băm từng bản ghi, ký theo đợt |

### 8.4 Lý do chọn, crypto-agility và hậu lượng tử

- **ECDSA P-256 cho SVID:** SPIRE không cấp Ed25519; P-256 nhỏ và nhanh hơn RSA-2048, được TLS 1.3 và JOSE hỗ trợ.
- **AES-256-GCM:** có AES-NI trên c7i/m7i. Mỗi DEK chỉ mã hóa một lần nên nonce ngẫu nhiên 96 bit không có rủi ro lặp, không cần GCM-SIV.
- **RFC 9421 thay vì DPoP:** DPoP dành cho client OAuth; RFC 9421 phủ cả body và đi qua proxy. Đây là hiện thực theo tinh thần draft IETF WIMSE HTTP-Signature (Internet-Draft, *không* phải chuẩn chính thức).
- **Thu hồi bằng TTL ngắn**, không dùng CRL/OCSP, vì SPIFFE không định nghĩa CRL/OCSP cho SVID.
- **Agility:**
  - bản ghi mã hóa lưu `alg`, `kek_version`, `aad_version`;
  - token có `alg`/`kid`;
  - SPIRE chỉ cần đổi `*_key_type` để đổi thuật toán SVID.
- **Hậu lượng tử (Track J, GĐ7).** Đo bằng chính image payment-svc và `trustkit.tls.make_context`, dữ liệu ở [evidence/D9_pqc.csv](../../evidence/D9_pqc.csv). Kết quả:
  - Với cấu hình mặc định, hai đầu trustkit (OpenSSL 3.5.9) **thương lượng `X25519MLKEM768`**.
  - ClientHello mang hai key share (hybrid + X25519, 1 456 B).
  - Tổng bắt tay mTLS là 5 859 B so với 3 536 B khi ép X25519: **+2 323 B (+66 %)**.
  - CPU hai phía p50 2,77 ms so với 2,33 ms: +0,44 ms. Ép riêng `X25519MLKEM768` (một key share) thì +0,18 ms.

  Thiết kế GĐ0 ghi nhóm X25519/secp256r1. Thực tế, thư viện mặc định đã dùng nhóm lai, và các số đo độ trễ ở GĐ6 đã bao gồm chi phí đó. Tính chất hậu lượng tử **chỉ** áp dụng cho trao đổi khóa TLS giữa hai đầu OpenSSL 3.5. Xác thực và toàn bộ PKI vẫn là ECDSA, vì SPIRE chưa cấp ML-DSA.

---

## 9. Hiện thực (Pha 8, A8)

### 9.1 Cấu trúc và tái lập

| Lớp | Vị trí | Ghi chú |
|---|---|---|
| Hạ tầng AWS | [infra/](../../infra/) (Terraform state local, IMDSv2 `required`, hop 1, không instance profile) | `make lab-up/lab-down` |
| k3s + nền tảng | `infra/cloud-init/`, [platform/](../../platform/) (Helm values, `make deploy`) | dựng lại toàn cụm khoảng 14,7 phút (GĐ1) |
| PKI | [pki/](../../pki/) (SoftHSM2 + PKCS#11), [vault/](../../vault/) (setup idempotent, policy) | Root chỉ trên laptop |
| Danh tính | [platform/identities/](../../platform/identities/) (`registry.yaml`, `ClusterSPIFFEID`) | registry là nguồn duy nhất cho ID mong đợi |
| Thư viện | [services/trustkit/](../../services/trustkit/) (khoảng 3 400 dòng Python, 225 pytest) | dùng chung cho 5 service |
| Service | `services/{order,payment,report}-svc`, `gateway`, `sts`, `p0` (baseline) | image ghim digest ([services/images.lock](../../services/images.lock)) |
| Policy | [policies/nt2205/](../../policies/nt2205/) (Rego, `policy_version`, 38 `opa test`) | |
| Kiểm thử | [tests/](../../tests/) (pytest điều phối AT-01…15), `scripts/gd2…gd7/` | |
| Benchmark | [bench/](../../bench/) (k6, cold start, báo cáo) | |
| Phiên bản | [versions.lock](../../versions.lock) | Python 3.12.16, OpenSSL 3.5.9, SPIRE 1.16.0, Vault 2.2.2, OPA 1.19.0, Keycloak 26.8.1, k3s v1.37.3 |

### 9.2 Đọc qua mã nhạy cảm về bảo mật (trustkit)

| Module | Điểm then chốt | Hành vi khi lỗi |
|---|---|---|
| [source.py](../../services/trustkit/trustkit/source.py) | Stream X.509-SVID/bundle từ Workload API; `PermissionDenied` lúc khởi động là tạm thời (thử lại 200 ms); mỗi lần xoay tăng `generation` | Không có SVID thì **không mở cổng** ([service.py](../../services/trustkit/trustkit/service.py)); SVID không phải ID của chính service thì thoát |
| [tls.py](../../services/trustkit/trustkit/tls.py) | `minimum = maximum = TLSv1_3`, `CERT_REQUIRED` hai phía, `VERIFY_X509_STRICT`, tắt `PARTIAL_CHAIN`, trust store **chỉ** bundle; kiểm exact ID trong `do_handshake` trước byte ứng dụng; khóa nạp qua `memfd`; tắt session ticket | `SpiffePeerError(code)`, sự kiện `authn` với mã ổn định (`chain_untrusted`, `cert_expired`, `spiffe_id_not_allowed`, `tls_version_rejected`…) |
| [httpsig.py](../../services/trustkit/trustkit/httpsig.py) | RFC 9421: kiểm theo thứ tự cert → keyid → chữ ký → thời gian/nonce → digest → JWT; header nhạy cảm có mặt mà không được ký → từ chối; `@target-uri` logic | Dừng ở bước đầu tiên thất bại, mã riêng từng bước |
| [jwtsvid.py](../../services/trustkit/trustkit/jwtsvid.py), [tokens.py](../../services/trustkit/trustkit/tokens.py) | Chỉ ES256; `kid` từ JWKS cấu hình, bỏ qua `jwk/jku/x5u/x5c`; `typ` tường minh cho token ủy quyền (RFC 8725 §3.11); leeway 30 s (5 s cho token ủy quyền, sửa ở GĐ4 khi test AT11-17 phát hiện TTL thực 150 s) | Từ chối `alg=none`, `HS*`, token sai kiểu |
| [sts.py](../../services/trustkit/trustkit/sts.py) | RFC 8693: actor = peer mTLS; scope **từ chối** khi vượt, không âm thầm cắt; không đổi lồng nhau | Mã lỗi RFC 6749 + lý do ổn định |
| [pep.py](../../services/trustkit/trustkit/pep.py) | Chỉ cho phép khi HTTP 200 + `allow === true` + có `policy_version`; timeout 1 s; kiểm TLS của PDP | `pdp_timeout`, `pdp_unavailable`, `pdp_tls_untrusted`, `pdp_malformed`… đều là Deny |
| [envelope.py](../../services/trustkit/trustkit/envelope.py) | DEK `AESGCM.generate_key(256)`, nonce `os.urandom(12)`, AAD theo bản ghi; xóa tham chiếu DEK sau khi dùng | `dek_aead_auth_failed`, `vault_cipher_auth_failed`, `vault_key_version_disallowed` |
| [vault.py](../../services/trustkit/trustkit/vault.py), [db.py](../../services/trustkit/trustkit/db.py) | Đăng nhập bằng JWT-SVID, token trong RAM, `revoke-self` khi tắt; DB creds xin lại ở 2/3 lease; CA bundle ghi vào memfd | Lỗi xác thực DB → xin creds mới một lần |
| [audit.py](../../services/trustkit/trustkit/audit.py), [anchor.py](../../services/trustkit/trustkit/anchor.py), [events.py](../../services/trustkit/trustkit/events.py) | Chuỗi băm JCS trên **mọi** sự kiện; điểm neo Ed25519; không bao giờ log khóa, JWT, mật khẩu, DEK | Vault lỗi → `audit_anchor_error`, chuỗi vẫn tiếp tục |

### 9.3 Vòng đời khóa, ngẫu nhiên, nonce

- Mọi khóa, nonce, `jti`, `boot_id`, DEK sinh từ CSPRNG của OS qua thư viện chuẩn. Không có primitive tự viết.
- Khóa riêng của SVID không chạm đĩa: Workload API → RAM → memfd → OpenSSL.
- DEK chỉ tồn tại trong RAM khi dùng. Giới hạn của Python: chỉ xóa được tham chiếu, không bảo đảm zeroize.
- Nonce AES-GCM: mỗi DEK một lần mã hóa.
- Nonce RFC 9421: cache 90 s theo `keyid`.
- `jti` token ủy quyền: cache RAM + `UNIQUE` trong PostgreSQL, nên không dùng lại được ở replica khác.
- Không có secret tĩnh trong 5 service. Mật khẩu `vault_admin` được Vault `rotate-root` ngay, nên không ai biết.

### 9.4 Phân tích chống dùng sai và giới hạn hiện thực

- **Mã lý do ổn định ở mọi điểm từ chối.** Test so khớp chính mã này, nên một thay đổi làm lệch nhánh kiểm sẽ bị phát hiện (ví dụ GĐ4 đổi C-02 từ `spiffe_id_not_allowed` sang `caller_not_permitted`, và việc đổi này được ghi lại).
- **Lỗi tìm thấy nhờ test** (mỗi giai đoạn có bảng "lỗi tìm thấy và sửa"):
  - leeway chung làm token ủy quyền sống 150 s thay vì 120 s (GĐ4);
  - order-svc chép dữ liệu thanh toán ra ngoài envelope (GĐ5, đã sửa và di trú dữ liệu cũ);
  - `cryptography` 51 không xác minh được chain có name constraint URI, nên chuyển sang pyOpenSSL (GĐ3);
  - Vault Transit không rewrap được ciphertext có `associated_data`, nên chuyển sang khóa derived (GĐ5).
- **Giới hạn:**
  - Python `ssl` không có callback trong lúc bắt tay (R-05);
  - cache nonce theo replica (R-06);
  - đoạn proxy HTTP không bí mật (R-07);
  - side-channel chưa phân tích (dựa vào OpenSSL và `cryptography`; so sánh chuỗi định danh không phải bí mật).

---

## 10. Kiểm thử an ninh và đối kháng (Pha 9, A9)

### 10.1 Phương pháp

```text
pytest tests/ (laptop) ──ssh──▶ cp-01: scripts/gd{3,4,5,6}/remote.sh <suite> ──kubectl exec──▶ pod tấn công / pod service
   mỗi ca in MỘT dòng JSON: expected_decision/reason, actual_decision/reason, pass, số đo
   ⇒ evidence/D7_attacks.csv (146 dòng) + docs/GD6/evidence/summary-attacks-*.txt
```

- **Cùng một tấn công trên P0 và kiến trúc mới.** Kế hoạch dự đoán "P0: thành công", nên ca P0 có `expected = allow`.
- **Đối chứng:** mỗi nhóm có ca hợp lệ đi cùng đường, phải được phép.
- **PASS = khớp cả quyết định lẫn mã lý do.**
- **Không ghi bằng chứng chứa bí mật:** `lab.guard()` / `jwt_guard` từ chối đầu ra có JWT, `hvs.` hoặc khóa riêng. gitleaks quét lại thư mục bằng chứng.

### 10.2 Bộ kiểm thử

| Mức | Số lượng | Kết quả |
|---|---|---|
| Unit/integration trustkit (pytest, image Linux) | 225 | 225/225 |
| `opa test` | 38 | 38/38 |
| Trong cụm theo giai đoạn | GĐ3: 31 · GĐ4: 63 · GĐ5: 92 | đạt toàn bộ |
| Bộ tấn công GĐ6 (16 test pytest, 146 dòng D7) | 98 tấn công mới, 15 tấn công P0, 25 đối chứng, 8 diễn tập | 146/146 |
| GĐ7: Track J | 5 biến thể × 300 bắt tay | D9 |
| GĐ7: CHK-NOIP, kiểm ma trận | 26 dòng, 17 SR | 0 vi phạm |

### 10.3 Kết quả theo kịch bản

| AT | Kịch bản | P0 | Kiến trúc mới → lý do |
|---|---|---|---|
| AT-01 | Pod rogue gọi thẳng payment-svc | **thành công** | 4/4: `no_client_certificate`, `tls_version_rejected`, `not_tls`, `signature_missing` |
| AT-02 | SA/ns/image khác | — | 3/3 `no_identity_issued` |
| AT-03 | CA tự dựng / `evil.lab` | — | 4/4 `chain_untrusted` |
| AT-04 | report-svc giả order-svc | **thành công** | 3/3 `caller_not_permitted`, `spiffe_id_not_allowed` |
| AT-05 | SVID hết hạn / Agent ngừng | **thành công** | 3/3 `cert_expired`, `no_svid_port_closed` |
| AT-06 | Phát lại JWT-SVID / request ký | **thành công** | 8/8 `nonce_replay`, `signature_missing/invalid/expired`, `jwt_sub/audience_mismatch` |
| AT-07 | Gateway sửa body/X-User | **thành công** | 4/4 `content_digest_mismatch`, `signature_invalid`, `signature_incomplete` |
| AT-08 | report-svc POST /payments | **thành công** | 9/9 `caller_not_permitted`, `tenant_mismatch`… + `policy_version` |
| AT-09 | OPA ngừng | — | 6/6 `pdp_timeout`, `pdp_unavailable` |
| AT-10 | Forward token Keycloak | — | 3/3 `delegation_typ_invalid`, `token_required` |
| AT-11 | Leo quyền ở sts | — | 17/17 (scope, aud, alg, actor, jti, cnf, expired) |
| AT-12 | report-svc unwrap DEK | **thành công** (12 số thẻ rõ) | 21/21 Vault 403 / 400, PostgreSQL 42501 |
| AT-13 | Thu hồi entry payment-svc | — | Workload API ngừng sau 9,0 s; **deny sau 298,2 s ≤ TTL 300 s** |
| AT-14 | Secret tĩnh | **có secret** | 9/9: 0 phát hiện ở repo, lịch sử, image, env |
| AT-15 | IMDS | bị chặn (hạ tầng) | 2/2 `imds_unreachable`; IAM 404 |

Diễn tập:
- **Xoay vòng:** xoay ở 0,503 TTL, 0/152 lỗi.
- **SPIRE Agent ngừng:** service đang chạy không gián đoạn; pod mới chờ; phục hồi 3,0 s.
- **SPIRE Server ngừng 67 s:** mTLS tiếp tục; JWT-SVID audience mới không cấp được; Vault login 34/34.
- **KEK:** rotate v5→v6 + rewrap 68/68, retire version cũ.
- **Audit:** 9/9 kiểu sửa bị phát hiện.
- **Envelope:** 22/22 ca hoán đổi/sửa ciphertext bị phát hiện.

### 10.4 Benchmark

k6, 20 req/s × 60 s × 3 lần cho mỗi cấu hình, 0 lỗi. Máy chủ đo dùng cùng image, SA, trustkit với service thật; nghiệp vụ để trống.

| Cấu hình | p50 | p95 | p99 | Δp50 |
|---|---:|---:|---:|---:|
| P0 (HTTP + IP + key) | 1,25 | 1,70 | 2,37 | — |
| mTLS (giữ kết nối) | 1,63 | 2,17 | 2,81 | +0,38 |
| mTLS, bắt tay mỗi request | 2,55 | 3,53 | 5,24 | +1,30 |
| mTLS + JWT + OPA | 6,91 | 8,73 | 10,54 | +5,66 |
| Đầy đủ + ủy quyền (đổi token + gọi) | 17,76 | 22,31 | 27,72 | +16,51 |

Cold start Knative: 1,37 s không SVID, 5,87 s có SVID (trung vị). Cấp SVID khi pod khởi động: p50 3,6 s, nhưng ký chỉ 24 ms; thời gian còn lại là đường đăng ký entry. Biểu đồ ở [docs/GD6/evidence/](../GD6/evidence/).

### 10.5 Phủ và giới hạn

Phủ đủ mọi T-01…T-17 với ít nhất một tấn công và một đối chứng. Chưa có:
- fuzz parser (structured fields, JOSE);
- kiểm side-channel;
- thống kê nhiều lần chạy cho mọi ca;
- kẻ tấn công có root trên node.

Cụ thể ở [10-evaluation.md §9](10-evaluation.md#9-giới-hạn-của-kiểm-thử-và-nguy-cơ-tự-tin-giả).

---

## 11. Đánh giá, bằng chứng, rủi ro còn lại và giới hạn (Pha 10, A10)

Bản đầy đủ ở [docs/GD7/10-evaluation.md](10-evaluation.md). Ma trận máy đọc ở [docs/GD7/traceability.csv](traceability.csv). Kiểm tự động bằng `make gd7-trace`, kết quả ở [docs/GD7/evidence/trace-check.txt](evidence/trace-check.txt).

### 11.1 Ma trận truy vết

26 dòng Threat → Invariant → SR → CR → Mechanism → Implementation control → Test → Evidence. Kết quả: **23 verified, 2 partial (TR-15 xoay vòng dưới tải; TR-26 PQ), 1 not_verified (TR-25 federation)**.

Checker đếm lại D7 cho từng dòng, kiểm mọi file bằng chứng tồn tại, kiểm phủ T/SR/CR/M/I, và suy trạng thái SR theo "mắt xích yếu nhất". Checker đã được kiểm thử đột biến.

### 11.2 Trạng thái yêu cầu

| | verified | partial | not verified |
|---|---|---|---|
| SR bắt buộc (15) | SR-01…10, 12…15 (14) | SR-11 | — |
| SR tùy chọn (2) | — | SR-17 | SR-16 |
| CR (17) | 14 | CR-11, CR-17 | CR-16 |

SR-11 chỉ đạt một phần: tiêu chí ghi "dưới tải k6 liên tục", trong khi bằng chứng chỉ có monitor 1 req/s (0/152 lỗi), 16 lần xoay ở D2, rotate KEK khi service chạy và diễn tập SPIRE Server ngừng.

### 11.3 So sánh định lượng P0 và kiến trúc mới

| | P0 | Mới |
|---|---|---|
| Tấn công thành công | 12/15 | 0/98 |
| Secret tĩnh | 2, dùng chung 3 pod | 0 |
| Dữ liệu thanh toán ở DB | rõ | AES-256-GCM, DEK/bản ghi |
| Blast radius khi lộ một credential | toàn bộ API + owner DB | quyền của một service ≤ TTL; tạo thanh toán vẫn cần token ủy quyền gắn khóa order-svc |
| Thu hồi | thủ công | ≤ TTL (298,2 s ở TTL 5 phút) |
| Độ trễ p50 | 1,25 ms | 1,63 ms (mTLS) … 17,76 ms (đầy đủ + ủy quyền) |

### 11.4 Rủi ro còn lại chính

Danh mục 22 mục, có khả năng, ảnh hưởng và đề xuất, nằm ở [10-evaluation.md §6](10-evaluation.md#6-rủi-ro-còn-lại). Ưu tiên trong mô hình đe dọa:
- **R-01:** cửa sổ thu hồi bằng TTL, ≤ 1 h ở cấu hình vận hành.
- **R-11:** secret nền tảng (Keycloak, Grafana, khóa TLS nền tảng) còn tĩnh; khóa CA k3s và khóa ký SA token trên đĩa cp-01.
- **R-22:** JWT-SVID `aud=vault` là bearer: lộ trong 5 phút → token Vault 10 phút. Đề xuất Vault cert auth bằng X.509-SVID.

Đáng chú ý khác:
- R-04: khóa JWT đổi khi SPIRE Server restart, đã thấy Vault từ chối 46 s;
- R-06: phát lại một lần sang replica khác cho route không có `jti`;
- R-07: đoạn proxy HTTP không bí mật;
- R-13: cold start +4,5 s;
- R-15: chưa có NetworkPolicy egress chặn IMDS.

### 11.5 Đánh đổi

- **Chi phí mật mã nhỏ, chi phí kiến trúc lớn.**
  - mTLS +0,38 ms; bắt tay ECDSA + exact ID khoảng 0,9 ms; hybrid KEM +2,3 KB và +0,2…0,4 ms;
  - PDP tách node +5,3 ms; token exchange mỗi thanh toán +11,2 ms;
  - với serverless: cold start +4,5 s do đường đăng ký theo `pod-uid`.
- **TTL** là núm vặn chung của ba thứ: cửa sổ thu hồi (R-01), khả năng chịu SPIRE Server ngừng (khoảng 1/2 TTL), và tải cấp phát.
- **Fail-closed** đổi khả dụng lấy an toàn: OPA chết thì 100 % bị từ chối.
- **Tự host và Root ngoại tuyến** đổi chi phí vận hành (unseal tay, ký Intermediate tay, nhiều thành phần) lấy khả năng quan sát và kiểm thử mọi khóa và chính sách.
- **trustkit thay mesh:** minh bạch và kiểm được, nhưng không có callback trong lúc bắt tay và phải viết thư viện cho từng ngôn ngữ.

### 11.6 Độ nhạy với mô hình đe dọa thay thế

- **Root trên wk-01:** kẻ tấn công lấy được SVID của 4 service ứng dụng trong TTL. Gateway kết thúc TLS của client trên node này, nên kẻ tấn công có thể đọc token người dùng (5 phút), tự đổi token ủy quyền như order-svc và unwrap DEK như payment-svc. Không lấy được Root, KEK, sts-signing. Biện pháp: coi node là ranh giới thiệt hại (evict agent, xóa entry, xoay KEK); tách gateway và payment-svc khỏi nhau; attest TPM.
- **Đĩa cp-01 / tài khoản AWS:** khóa CA k3s và khóa ký SA token cho phép giả projected SA token. Như vậy niềm tin của `k8s_psat` quy về một ổ EBS. Đổi sang `aws_iid` thì quy về AWS. Biện pháp: KMS provider, khóa SA trong HSM.
- **SPIRE Server / Vault / laptop bị chiếm:** mất trust domain. Name constraints và Root ngoại tuyến giới hạn phạm vi và cho phép phục hồi.
- **Lượng tử:** dữ liệu lưu trữ và kênh S2S hybrid vẫn đứng vững. Chữ ký ECDSA của PKI và token không đứng vững.
- **Môi trường khác** (Lambda, mesh): giữ I3–I7 và I10 với execution role / mesh CA, nhưng mất Workload API chuẩn, hoặc mất PoP lớp ứng dụng qua proxy nếu không thêm RFC 9421.

### 11.7 Giới hạn và cải tiến

Giới hạn:
- lab 3 node, 20 req/s; D7 một lần chạy chính;
- Track J đo ngoài cụm; Track I không làm.

Cải tiến theo thứ tự lợi ích / công sức:
1. NetworkPolicy chặn IMDS và giới hạn OPA;
2. deny theo SPIFFE ID/serial ở OPA để thu hồi tức thì;
3. Vault cert auth;
4. chạy lại SR-11 dưới tải k6;
5. pcap trong cụm và ép `Groups` hybrid;
6. cache nonce dùng chung;
7. Track I;
8. KMS provider cho k3s.

---

## 12. Kết luận

**Kết luận có phạm vi** (theo mẫu §3 Pha 10 của guideline):

> Với giả định kernel của node, SPIRE Server, Vault, Keycloak và laptop quản trị không bị chiếm, AWS cách ly đúng và đồng hồ node đồng bộ;
> trong mô hình đe dọa gồm kẻ tấn công điều khiển pod trong cụm, service hợp lệ bị lạm dụng, proxy/gateway bị chiếm, kẻ đọc được repo/image/snapshot EBS/DB và kẻ đánh cắp token hay request (T-01…T-17);
> các test AT-01…AT-15, AT-12b, AT-AUD, SD-01…06 cùng các kiểm tra CHK-NOIP/SG/PKI/EBS và DB-CREDS
> (146/146 dòng D7 khớp mong đợi; 98/98 tấn công bị chặn, trong khi cùng các tấn công đó thành công 12/15 trên baseline P0)
> **hỗ trợ** SR-01…SR-10 và SR-12…SR-15, và **hỗ trợ một phần** SR-11.
> SR-16 chưa kiểm chứng.
> Về hậu lượng tử, bằng chứng chỉ hỗ trợ khẳng định hẹp: trustkit trong image service mặc định thương lượng `X25519MLKEM768` cho trao đổi khóa TLS 1.3. Xác thực và chuỗi PKI vẫn là ECDSA.

Báo cáo không khẳng định hệ thống "an toàn" ngoài mô hình đó. Với root trên node hoặc khi SPIRE Server/Vault bị chiếm, §11.6 nêu rõ những gì không còn đúng.

**Đóng góp chính:**
1. Chuỗi tin cậy tự làm chủ từ Root ngoại tuyến tới SVID của từng instance serverless. Mỗi mắt xích kiểm được bằng `openssl verify` và test âm.
2. Kết hợp xác thực transport (mTLS exact ID) với xác thực lớp ứng dụng (RFC 9421 + JWT-SVID có ràng buộc `sub` = cert), giữ được danh tính qua chuỗi proxy của Knative.
3. Ủy quyền RFC 8693 có `cnf` gắn khóa actor và `jti` một lần trên mọi replica.
4. Envelope encryption ràng buộc ngữ cảnh ở cả hai lớp, rewrap được khi xoay KEK.
5. Bộ tấn công chạy song song trên baseline cho bằng chứng so sánh.
6. Ma trận truy vết có checker tự động, không phải bảng viết tay.

---

## Phụ lục

### A. Cấu trúc mã nguồn

```
infra/            Terraform (VPC, SG, 3 EC2, IMDSv2), cloud-init k3s
platform/         Helm values: SPIRE, Vault, Knative, Keycloak, OPA, CNPG, Loki/Alloy/Grafana; identities/
pki/              Root CA SoftHSM2 (PKCS#11), ký Intermediate
vault/            vault.sh (init/unseal/generate-root/rotate-kek), setup.sh, policies/*.hcl
keycloak/         realm JSON (không secret)
policies/         Rego nt2205 + test + manifest (policy_version)
services/         trustkit/ (thư viện), order-svc, payment-svc, report-svc, gateway, sts, p0, svid-probe
tests/            pytest điều phối AT-01…AT-15 (GĐ6)
bench/            k6, cold start, report
scripts/          lab.sh, cluster.sh, gd2…gd7.sh (+ remote.sh theo giai đoạn)
evidence/         D1…D9 (CSV)
docs/GD0…GD7/     tài liệu từng giai đoạn + evidence/
```

### B. Danh mục ca kiểm thử

- Toàn bộ 146 ca, mỗi ca có `expected_*`, `actual_*`, `metric`: [evidence/D7_attacks.csv](../../evidence/D7_attacks.csv).
- Kiểm thử từng giai đoạn: [docs/GD3](../GD3/README.md) §5, [GD4](../GD4/README.md) §7, [GD5](../GD5/README.md) §8, [GD6](../GD6/README.md) §3–4.

### C. Tham số và cấu hình

| Tham số | Giá trị | Nơi cấu hình |
|---|---|---|
| X.509-SVID TTL | 1 h (đo được 3 610 s), xoay ở ~0,46 TTL | `platform/spire/values.yaml` |
| JWT-SVID TTL | 5 phút | như trên |
| CA SPIRE TTL | 24 h | như trên |
| Token ủy quyền | 120 s, leeway 5 s | `services/sts`, `trustkit/tokens.py` |
| Token Keycloak | 5 phút, leeway 30 s | `keycloak/realm-nt2205.json` |
| Token Vault của service | 10 phút | `vault/setup.sh` |
| Lease DB | 15 phút (tối đa 1 h) | như trên |
| Cửa sổ RFC 9421 | `created` ±30 s, `expires` +60 s, cache nonce 90 s | `trustkit/httpsig.py` |
| Timeout PDP | 1 s | `trustkit/pep.py` |
| Điểm neo audit | 100 bản ghi / 60 s | `trustkit/anchor.py` |
| Shamir | 5 mảnh, ngưỡng 3 | `vault/vault.sh` |

### D. Tái lập

```bash
make lab-up && make unseal                 # bật 3 EC2, unseal Vault 3/5
make deploy                                 # nền tảng (GĐ1–GĐ2)
make gd3-deploy gd4-platform gd4-deploy gd5-platform gd5-deploy
make test                                   # opa test + pytest trustkit
make gd6-attacks gd6-bench gd6-cold gd6-report
make gd7                                    # Track J (Docker cục bộ) + D1 + D9 + kiểm ma trận
make lab-down
```

### E. Tài liệu tham khảo

1. SPIFFE Standard: SPIFFE ID, X.509-SVID, JWT-SVID, Workload API (bản ổn định 2026).
2. IETF WIMSE: draft-ietf-wimse-arch-08, draft-ietf-wimse-workload-creds-02, draft-ietf-wimse-http-signature-06. **Internet-Draft, đang soạn thảo**, chỉ dùng làm hướng nghiên cứu.
3. RFC 9421 HTTP Message Signatures; RFC 9530 Digest Fields.
4. RFC 8693 OAuth 2.0 Token Exchange; RFC 8705 mTLS-bound tokens; RFC 8725 JWT BCP; RFC 9700 OAuth 2.0 Security BCP; RFC 9449 DPoP.
5. RFC 9846 TLS 1.3; RFC 10024 hybrid key agreement cho TLS 1.3; NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA).
6. RFC 8785 JSON Canonicalization Scheme.
7. NIST SP 800-207A; SP 800-204, 204A/B/C.
8. Tài liệu môn: Cryptography and Applications Project Guideline; đặc tả Capstone Project 26.

### F. Bảng tra artifact A1–A10

| Artifact | Vị trí |
|---|---|
| A1 System model | §2; [docs/GD0/05-architecture.md](../GD0/05-architecture.md); [aws-trust-addendum.md](../GD0/aws-trust-addendum.md); [evidence/D1_service_ontology.csv](../../evidence/D1_service_ontology.csv) |
| A2 Asset inventory | §3; aws-trust-addendum §2; 05-architecture §6 |
| A3 Threat model | §4; [04-requirements.md](../GD0/04-requirements.md) §1 |
| A4 Security requirements | §5; [04-requirements.md](../GD0/04-requirements.md) §2 |
| A5 Security architecture | §6; [05-architecture.md](../GD0/05-architecture.md) |
| A6 Cryptographic requirements | §7; [06-crypto-req.md](../GD0/06-crypto-req.md) |
| A7 Cryptographic design | §8; [07-crypto-design.md](../GD0/07-crypto-design.md) |
| A8 Implementation | §9; `infra/ pki/ vault/ platform/ services/ policies/`; báo cáo GĐ1–GĐ5 |
| A9 Security tests | §10; `tests/`, `scripts/`, [evidence/D2…D8](../../evidence/); báo cáo GĐ2–GĐ6 |
| A10 Evaluation | §11; [10-evaluation.md](10-evaluation.md); [traceability.csv](traceability.csv); [sr-status.csv](sr-status.csv); [evidence/D9_pqc.csv](../../evidence/D9_pqc.csv) |
