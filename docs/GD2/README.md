# GĐ2 — Identity plane và bootstrap (21/12 – 27/12/2026): báo cáo hoàn thành

Ngày thực hiện: 10/12/2026 (làm sớm so với lịch). Trạng thái: **hoàn thành**. Track A, B.

## 1. Sản phẩm đầu ra

| Sản phẩm (theo kế hoạch) | Vị trí | Trạng thái |
|---|---|---|
| SPIRE Server với `UpstreamAuthority "vault"`, SPIRE Agent dạng DaemonSet, node attestation `k8s_psat`, SPIFFE CSI Driver, OIDC Discovery Provider, cài bằng Helm | [platform/spire/values.yaml](../../platform/spire/values.yaml), `c_spire` trong [platform/deploy.sh](../../platform/deploy.sh), `make spire` | ✅ |
| Entry cho từng service bằng `ClusterSPIFFEID` theo namespace + service account (+ image cho payment-svc), không tạo entry bằng lệnh tay | [platform/identities/cluster-spiffe-ids.yaml](../../platform/identities/cluster-spiffe-ids.yaml) | ✅ |
| payment-svc trên Knative nhận socket Workload API qua CSI | Feature flag trong [platform/knative/serving.yaml](../../platform/knative/serving.yaml); ksvc trong [services/svid-probe/k8s/probes.yaml](../../services/svid-probe/k8s/probes.yaml) | ✅ chạy được trên Knative, không cần phương án dự phòng |
| Mỗi service nhận đúng SPIFFE ID | Identity probe [services/svid-probe/](../../services/svid-probe/), `make gd2-verify` | ✅ 5/5 |
| Track A: 5 replica trên 2 node cùng SPIFFE ID; pod lạ không nhận SVID | `make gd2-tests` ([scripts/gd2.sh](../../scripts/gd2.sh) `track-a`, `negative`) | ✅ |
| Track B: thời gian cấp SVID khi pod start, thời gian xoay vòng | `make gd2-measure`, `make gd2-rotation` | ✅ |
| `evidence/D2_credential_lifecycle.csv` | [evidence/D2_credential_lifecycle.csv](../../evidence/D2_credential_lifecycle.csv), dựng bởi [scripts/gd2/lifecycle_csv.py](../../scripts/gd2/lifecycle_csv.py) | ✅ |
| Thêm: listener TLS 1.3 cho Vault (kế hoạch để ở GĐ5) | [platform/vault/values-tls.yaml](../../platform/vault/values-tls.yaml), `make vault-tls` | ✅ (lý do ở §7) |
| Thêm: Kubernetes auth của Vault chỉ cho SPIRE ký CA | [vault/policies/spire-upstream.hcl](../../vault/policies/spire-upstream.hcl), `make vault-spire` | ✅ |

## 2. Identity plane đã dựng

```text
laptop (offline)          wk-02                       cp-01                                   wk-01 / wk-02 / cp-01
Root CA P-384  ──ký──▶  Vault pki_int P-256  ──ký (sign-intermediate, TLS 1.3)──▶  SPIRE Server CA P-256 24h  ──▶  X.509-SVID P-256 1h
(SoftHSM2)              pathlen:1, NC URI:nt2205.lab   Kubernetes auth, policy spire-upstream    pathlen:0, khóa trong RAM          qua Agent → CSI → Workload API
                                                                                    └─ khóa JWT P-256 (RAM) ──▶  JWT-SVID ES256 5 phút → JWKS qua OIDC Discovery
```

| Thành phần | Nơi chạy | Cấu hình chính |
|---|---|---|
| SPIRE Server 1.16.0 (StatefulSet) + spire-controller-manager 0.8.1 | cp-01 (toleration `CriticalAddonsOnly`), ns `spire-server` (PSA **restricted**) | `ca_key_type`/`jwt_key_type = ec-p256`, `ca_ttl = 24h`, `default_x509_svid_ttl = 1h`, `default_jwt_svid_ttl = 5m`, `agent_ttl = 1h`; `KeyManager "memory"`; `audit_log_enabled`; datastore SQLite trên PV `local` tĩnh |
| UpstreamAuthority `vault` | SPIRE Server → `https://vault.security.svc:8200` | `pki_mount_point = pki_int`, tin Root CA offline (`vault-ca`), Kubernetes auth role `spire-server` với projected SA token audience `vault` |
| SPIRE Agent 1.16.0 (DaemonSet) | cả 3 node, ns `spire-system` (PSA privileged) | `k8s_psat` (audience `spire-server`, chỉ SA `spire-system:spire-agent`), workload attestor `k8s` **kiểm chứng chỉ kubelet bằng CA của API server** (chart mặc định bỏ qua), khóa trong RAM |
| SPIFFE CSI driver 0.4.0 | cả 3 node | Driver `csi.spiffe.io`, pod mount readOnly, không cần hostPath trong namespace ứng dụng |
| OIDC Discovery Provider 1.16.0 | cp-01 | HTTPS bằng X.509-SVID của chính nó (`spiffe://nt2205.lab/ns/spire-server/sa/spire-spiffe-oidc-discovery-provider`, DNS SAN tên Service), `jwt_issuer = https://oidc-discovery.nt2205.lab` |
| Trust bundle | ConfigMap `spire-system/spire-bundle` + Workload API | Chỉ **một** X.509 authority: Root CA offline (SHA-256 `A6:64:E0:1A:…:AE:A9:2E:C4`) |

Cấu hình Vault cho SPIRE (`make vault-spire`): auth `kubernetes/` (Vault gọi TokenReview bằng SA của chính nó), role `spire-server` ràng buộc `bound_service_account_names=spire-server`, `bound_service_account_namespaces=spire-server`, `audience=vault`, token 15 phút (tối đa 1 giờ), **không** gắn policy `default`. Policy `spire-upstream` chỉ có `update` trên `pki_int/root/sign-intermediate`.

## 3. Đăng ký danh tính bằng ClusterSPIFFEID

Mỗi service một `ClusterSPIFFEID` (`className: nt2205`):

| Service | SPIFFE ID | Chọn pod (controller) | Selector Agent kiểm khi attest |
|---|---|---|---|
| order-svc | `spiffe://nt2205.lab/ns/shop/sa/order-svc` | ns `shop`, nhãn `app.kubernetes.io/name=order-svc` | `k8s:ns:shop`, `k8s:sa:order-svc` |
| payment-svc (Knative) | `spiffe://nt2205.lab/ns/shop/sa/payment-svc` | ns `shop`, nhãn `payment-svc` | `k8s:ns:shop`, `k8s:sa:payment-svc`, `k8s:container-image:sha256:fc457ee3…5b08` |
| report-svc | `spiffe://nt2205.lab/ns/shop/sa/report-svc` | ns `shop`, nhãn `report-svc` | `k8s:ns:shop`, `k8s:sa:report-svc` |
| sts | `spiffe://nt2205.lab/ns/security/sa/sts` | ns `security`, nhãn `sts` | `k8s:ns:security`, `k8s:sa:sts` |
| gateway | `spiffe://nt2205.lab/ns/edge/sa/gateway` | ns `edge`, nhãn `gateway` | `k8s:ns:edge`, `k8s:sa:gateway` |

Thiết kế:

- Nhãn pod do người tạo pod đặt, nên chỉ dùng để controller chọn ứng viên. Quyết định cấp SVID nằm ở `workloadSelectorTemplates`, là những thuộc tính Agent hỏi kubelet chứ pod không tự khai: namespace, service account, image ID. Pod giả nhãn `order-svc` mà chạy bằng SA khác vẫn có entry nhưng không attest được.
- Tắt ClusterSPIFFEID `default` của chart (cấp `ns/<ns>/sa/<sa>` cho mọi pod ở mọi namespace) và `test-keys`. Không ClusterSPIFFEID nào chọn ns `rogue`.
- Controller tạo entry theo từng pod (`k8s:pod-uid:<uid>`, parent = agent của node chạy pod), xóa entry khi pod mất. `spire-server entry show` chỉ có entry của pod đang chạy ([identity-verify](evidence/) §4).
- Image ID là `containerStatuses[].imageID` mà kubelet báo. Image nạp thẳng vào containerd (không registry) nên giá trị là ID của image (`sha256:fc457ee3…`). GĐ3 đẩy image lên GHCR và thay bằng digest của manifest.

## 4. Tích hợp Knative

- Bật trong `KnativeServing.spec.config.features`: `kubernetes.podspec-volumes-csi`, `kubernetes.podspec-fieldref` (tên pod/node/IP cho log), `kubernetes.podspec-securitycontext` (runAsNonRoot, seccomp). Webhook Knative nhận ksvc có volume `csi.spiffe.io`; không phải dùng phương án dự phòng (Deployment + HPA).
- Image đặt tên `dev.local/...` để Knative không đi phân giải tag qua registry (miền nằm trong `registries-skipping-tag-resolving` mặc định).
- Pod payment-svc chạy 2 container (`app` + `queue-proxy`). Selector `container-image` áp cho container gọi Workload API (`app`), nên queue-proxy không ảnh hưởng.
- Probe chỉ mở cổng HTTP sau khi có SVID. Readiness của Knative vì vậy gồm cả thời gian cấp SVID, và request đầu tiên khi scale từ 0 chờ cả bước này (§6.3).

## 5. Điều kiện hoàn thành và bằng chứng

Điều kiện trong kế hoạch: *mỗi service in ra đúng SPIFFE ID của mình và SVID tự đổi serial sau mỗi chu kỳ TTL.*

| Kiểm tra | Kết quả | Bằng chứng |
|---|---|---|
| 5 service in ra SPIFFE ID của mình (`GET /svid` của probe, so với `registry.yaml`) | **5/5 khớp**: order-svc, payment-svc (Knative), report-svc, gateway trên wk-01; sts trên wk-02 | [identity-verify-20261210T063147Z.txt](evidence/identity-verify-20261210T063147Z.txt) §5 |
| SVID tự đổi serial sau mỗi chu kỳ | **16 lần xoay** trên 4 service, serial mới ≠ serial cũ 16/16, ID không đổi 16/16. Xoay ở 45,1–47,8 % TTL (1628–1726 s sau `notBefore`), còn khoảng 32 phút trước khi hết hạn | [rotation-20261210T063139Z.txt](evidence/rotation-20261210T063139Z.txt), D2 |
| Chain 4 tầng: `openssl verify -x509_strict -CAfile root-ca.crt -untrusted vault-int.pem -untrusted spire-ca.pem svid.pem` | **OK**. CA SPIRE: P-256, `CA:TRUE, pathlen:0`, URI `spiffe://nt2205.lab`, 24 h, do Vault Intermediate ký. SVID: P-256 / `ecdsa-with-SHA256`, `CA:FALSE`, đúng 1 URI SAN, EKU server+client. Bỏ Intermediate khỏi chain → `unable to get local issuer certificate` | identity-verify-20261210T063147Z.txt §6 |
| Trust bundle `nt2205.lab` | 1 X.509 authority = Root CA offline (SHA-256 trùng `pki/certs/root-ca.crt`); 1 khóa JWT EC P-256 | §7 |
| 3 Agent attest bằng `k8s_psat`, mỗi node một agent ID `…/k8s_psat/nt2205/<node-uid>` | Đạt (`Can re-attest: true`) | §3 |
| Entry chỉ do controller tạo từ ClusterSPIFFEID | 5 entry ứng dụng + 1 OIDC; selector `k8s:ns`, `k8s:sa`, `k8s:pod-uid` (+ image cho payment-svc); `entryFailures = 0` | §4 |
| OIDC Discovery + JWT-SVID | HTTPS bằng SVID (kiểm bằng Root), discovery + JWKS EC P-256. JWT-SVID `aud` = payment-svc, `sub` = order-svc, TTL 300 s, ES256 hợp lệ. `aud` sai, `sub` bị sửa, `alg: none` đều bị từ chối | §8 |
| SPIRE → Vault | Listener TLS 1.3 (TLS 1.2 → `alert protocol version`, HTTP → 400). SA token `spire-server`/aud `vault` → policy `spire-upstream`; mọi thao tác khác 403. Aud sai hoặc SA khác → login 403 | §9 |
| Knative + CSI | `kubernetes.podspec-volumes-csi` bật; ksvc payment-svc Ready với volume `csi.spiffe.io` | §10 |
| Track A: order-svc 5 replica trên 2 node | 5 pod, wk-01 ×2 + wk-02 ×3, 5 IP khác nhau, 5 serial khác nhau, **1 SPIFFE ID** | [track-a-20261210T043757Z.txt](evidence/track-a-20261210T043757Z.txt) |
| Track A: pod lạ không nhận SVID | `rogue` (giả nhãn order-svc): không có entry → `PermissionDenied: no identity issued`. `shop` + SA `default`: có entry nhưng `k8s:sa` không khớp → từ chối | [negative-20261210T042523Z.txt](evidence/negative-20261210T042523Z.txt) |
| Giả nhãn | SA `report-svc` gắn nhãn order-svc → từ chối (không lấy được ID order-svc) | như trên |
| Sai image (tiền đề AT-02) | Đúng ns + SA + nhãn payment-svc, image `gd2-alt` (`sha256:534effcf…`) → entry đòi `container-image:sha256:fc457ee3…` → **từ chối**. Đối chứng: đúng image → có SVID | như trên |
| PSA | `spire-server` restricted; `spire-system` privileged (chỉ Agent/CSI); namespace ứng dụng giữ baseline | §11 |

## 6. Số đo Track B (D2)

Nguồn: [evidence/D2_credential_lifecycle.csv](../../evidence/D2_credential_lifecycle.csv) (56 dòng), tóm tắt ở [d2-summary](evidence/). Đơn vị ms; n = số mẫu.

**Định nghĩa.** `svid_fetch_ms`: từ lúc thư viện Python sẵn sàng tới khi có X.509-SVID đầu tiên (đo trong tiến trình). `proc_to_svid_ms`: từ lúc kernel tạo tiến trình (`/proc/self/stat`, độ phân giải 10 ms). `create_to_svid_ms`: từ `creationTimestamp` của pod (độ phân giải 1 s, sai số ±1000 ms). `attempts`: số lần Workload API trả `PermissionDenied` trước khi có SVID, mỗi lần cách 200 ms.

### 6.1 Cấp SVID khi pod khởi động (Deployment, xóa pod 10 lần mỗi node)

| Service / node | n | svid_fetch p50 / p95 / max | proc_to_svid p50 / p95 | create_to_svid p50 / p95 |
|---|---|---|---|---|
| order-svc / wk-01 | 10 | 3610 / 6092 / 6176 | 4492 / 6969 | 5118 / 7621 |
| sts / wk-02 | 10 | 3311 / 5582 / 5590 | 4835 / 7131 | 5064 / 7240 |
| order-svc (Track A, scale 1→5 cùng lúc) / wk-01 + wk-02 | 5 | 3920 (wk-01), 6507 (wk-02) | 5213 / 8962 | 5873 / 9361 |

### 6.2 Cold start Knative (payment-svc, scale từ 0, 8 lần)

| Chỉ số | min | p50 | p95 | max |
|---|---|---|---|---|
| Request đầu tiên qua Kourier (curl `time_total`) | 3613 | 5726 | 8442 | 8682 |
| Pod tạo → có SVID | 3316 | 5537 | 8039 | 8168 |
| Thư viện sẵn sàng → có SVID | 1891 | 3938 | 6664 | 7028 |

Phần lớn thời gian cold start là **chờ SVID**: request đầu tiên chỉ chậm hơn mốc "pod có SVID" khoảng 200 ms. Cold start không có SVID (để so sánh) đo ở GĐ6 cùng k6.

### 6.3 Xoay vòng (TTL X.509-SVID 1 h)

| Chỉ số | min | p50 | max |
|---|---|---|---|
| Thời điểm xoay sau `notBefore` (s) | 1628 | 1674 | 1726 |
| Tỷ lệ TTL đã dùng khi xoay | 0,451 | 0,464 | 0,478 |

16 lần xoay trên order-svc, report-svc, gateway (wk-01) và sts (wk-02), mỗi pod 3–5 chu kỳ liên tiếp, khoảng cách đều ~27–28 phút. SPIRE Agent xoay ngay trước mốc 1/2 TTL (khớp thiết kế M4 "xoay ở 30 phút"), nên cửa sổ dùng một SVID bị lộ thực tế khoảng 28 phút, tối đa 60 phút nếu Agent ngừng hoạt động. Probe nhận SVID mới qua stream Workload API mà không khởi động lại.

### 6.4 Nhận xét

- **Ký SVID không phải nút cổ chai.** Khi entry đã có ở Agent, SVID tới trong 24 ms (order-svc lần 1, `attempts=1`). JWT-SVID có cache: 1–3 ms.
- Độ trễ 2–7 s đến từ đường đăng ký: pod được lên lịch → controller tạo entry (cần `nodeName` và UID) → SPIRE Server → Agent đồng bộ theo chu kỳ (khoảng 5 s). Phân bố gần đều trên 0–6 s khớp với chu kỳ đồng bộ đó. wk-02 trong Track A chậm hơn vì controller tạo 5 entry cùng lúc.
- Hệ quả cho GĐ3/GĐ6: service phải coi `PermissionDenied` lúc khởi động là tạm thời và không mở cổng trước khi có SVID. Readiness Knative/Kubernetes đã chặn traffic trong khoảng này. Nếu cần giảm cold start, có thể gán entry sẵn theo selector tĩnh (không theo `pod-uid`) để Agent có entry trước khi pod chạy, đổi lại phải bỏ ràng buộc theo từng pod.

## 7. Sai khác so với kế hoạch và lý do

| Kế hoạch | Thực tế | Lý do |
|---|---|---|
| TLS listener của Vault ở GĐ5 | Bật ở GĐ2 (`make vault-tls`): chứng chỉ `pki_int/roles/vault-server` EC P-256, 90 ngày, SAN `vault.security.svc`, `127.0.0.1`…; `tls_min_version = tls13` | SPIRE gửi projected SA token để đăng nhập Vault, rồi nhận token được ký CA SPIRE (tức in được SVID bất kỳ trong `nt2205.lab`). Trên HTTP, cả hai đi rõ trên VXLAN giữa cp-01 và wk-02. Lần dựng đầu Vault vẫn chạy HTTP (chưa có pki_int); `deploy.sh` tự dùng overlay TLS khi Secret `vault-tls` có |
| Chart SPIRE với datastore trên PVC | PV `local` tĩnh (`/var/lib/nt2205/spire-server`, 0700, uid 1000), StorageClass `spire-local` | local-path provisioner của k3s tạo helper pod không chịu taint `CriticalAddonsOnly:NoExecute` của cp-01, PVC treo ở Pending. Lần cài đầu thất bại vì lỗi này; đã gỡ release và cài lại |
| SPIRE Agent trên wk-01, wk-02 | Agent + CSI trên cả 3 node | OIDC Discovery Provider (cp-01) lấy bundle và chứng chỉ HTTPS qua Workload API nên cần Agent trên cp-01 |
| Workload attestor mặc định | `verification.type: apiServerCA` | Chart mặc định `skip` (không kiểm chứng chỉ kubelet). kubelet của k3s dùng chứng chỉ do server CA ký nên kiểm được |
| "image digest" cho payment-svc | Image ID của containerd (`sha256:…` của image cục bộ) | Chưa có registry ở GĐ2 (để ở GĐ3). Selector vẫn gắn danh tính với nội dung image: biến thể chỉ khác một nhãn (`gd2-alt`) đã bị từ chối |
| Service thật order/payment/report-svc, sts, gateway | Identity probe Python dùng chung một image, chạy dưới đúng ns + SA của từng service | Service thật viết ở GĐ3–GĐ5. Probe dùng py-spiffe (Workload API, `stream_x509_contexts`), cùng cách lấy SVID mà `trustkit` sẽ dùng |
| — | SVID TTL đo được 3610 s thay vì 3600 s | SPIRE lùi `notBefore` 10 s để chịu lệch đồng hồ (CA SPIRE lùi 30 s) |
| — | JWT issuer `https://oidc-discovery.nt2205.lab` | Tên không phân giải trong cụm. Bên xác minh (Vault GĐ5) dùng `jwks_url` tới Service `spire-spiffe-oidc-discovery-provider.spire-server.svc` và kiểm `iss` riêng |

## 8. Rủi ro và ghi chú kỹ thuật

- **Thời gian chờ SVID khi pod khởi động** (§6) chủ yếu là thời gian entry đi từ controller tới Agent, không phải thời gian ký. Trong khoảng đó Workload API trả `PermissionDenied: no identity issued`. Service GĐ3 phải coi lỗi này là tạm thời, thử lại, và không mở cổng trước khi có SVID (AT-05).
- **Khóa CA SPIRE và khóa JWT chỉ trong RAM.** Restart SPIRE Server thì xin Vault ký CA mới. SVID cũ vẫn hợp lệ vì trust anchor là Root offline, không phải CA SPIRE. JWT-SVID ký bằng khóa cũ (≤ 5 phút) không còn kiểm được qua JWKS.
- **Token Vault của SPIRE không có policy `default`**, nên không tự gia hạn được (`renew-self` bị 403). Log SPIRE có một dòng `Failed to renew auth token` lúc 04:20 UTC. Đây là chủ ý: token chỉ sống 15 phút. Theo mã nguồn plugin (`pkg/server/plugin/upstreamauthority/vault/vault.go`, v1.16.0), khi kênh gia hạn đóng, plugin xóa client đã cache (`p.vc = nil`) và đăng nhập lại bằng SA token mới ở lần ký CA kế tiếp (khoảng 12 giờ một lần, ở 1/2 `ca_ttl`). Cần kiểm thực tế khi CA SPIRE xoay lần đầu, khoảng 16:09 UTC 10/12/2026: log `X509 CA prepared` có `upstream_authority_id`, không có lỗi `failed to prepare authenticated client`.
- **Chứng chỉ server Vault 90 ngày** (tới 08/03/2027), chưa tự gia hạn. Đủ cho thời gian dự án. Gia hạn bằng `make vault-tls`.
- **Agent `hostNetwork` + `hostPID`** (ns `spire-system` privileged): Agent là thành phần tin cậy của node (TB2/TB3 trong [05-architecture.md](../GD0/05-architecture.md)). Không namespace ứng dụng nào được hạ PSA.
- **Probe không giữ khóa riêng ra ngoài tiến trình**: `/svid`, `/chain.pem`, `/bundle.pem` chỉ trả chứng chỉ công khai. Log không có JWT-SVID.

## 9. Việc còn lại nên làm tay

1. **Snapshot EBS sau GĐ2** (kế hoạch, mục vận hành), khi lab đang tắt. Datastore SPIRE trên cp-01 không chứa khóa ký.
2. Sau `make lab-down` → `lab-up` → `make unseal`: Agent attest lại (`k8s_psat`, `Can re-attest: true`). Nếu SPIRE Server khởi động khi Vault còn sealed, nó không lấy được CA: unseal rồi `kubectl -n spire-server delete pod spire-server-0`.

## 10. Đầu vào cho GĐ3

- `trustkit` lấy SVID như probe: `WorkloadApiClient(socket_path=unix:///spiffe-workload-api/spire-agent.sock)`, `stream_x509_contexts(retry_connect=False)` cộng vòng thử lại riêng, nạp lại `SSLContext` khi có sự kiện xoay vòng. Trust anchor là Root offline từ bundle. Chain do Workload API trả có 3 chứng chỉ (leaf, CA SPIRE, Intermediate Vault).
- Đường đẩy image lên GHCR + ghim digest: thay selector `k8s:container-image` của payment-svc bằng digest manifest. Kiểm tra lại giá trị `imageID` kubelet báo khi kéo từ registry.
- Vault JWT auth (GĐ5): `jwks_url = https://spire-spiffe-oidc-discovery-provider.spire-server.svc/keys`, `jwks_ca_pem` = Root CA, `bound_issuer = https://oidc-discovery.nt2205.lab`. Đường này đã kiểm bằng Python ở [identity-verify](evidence/) §8.
