# Runbook vận hành — nt2205.lab (Topic 26)

Runbook gồm bốn thủ tục mà đặc tả Topic 26 (mục 18) yêu cầu: **onboard service mới**, **xoay vòng credential**, **xử lý lộ identity**, **khôi phục khi SPIRE/Vault sập**. Kèm theo là phần vận hành hằng ngày của lab.

Mỗi thủ tục ghi rõ mức kiểm chứng:
- ✅ **đã diễn tập**: đã chạy trên cụm, có bằng chứng (đường dẫn kèm theo);
- ⚠ **chưa diễn tập**: suy ra từ cấu hình và script. Đọc kỹ trước khi chạy, và ghi bằng chứng nếu chạy.

## 0. Quy ước

| | |
|---|---|
| Nơi chạy lệnh | Laptop, Git Bash, tại gốc repo. `make` gọi các script trong `scripts/` và `vault/` |
| `kubectl` | Chạy trên cp-01: `ssh -F infra/ssh_config cp-01`, hoặc từ laptop `bash scripts/cluster.sh kubectl <tham số>` |
| `spire-server` | `kubectl -n spire-server exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server <lệnh> -socketPath /tmp/spire-server/private/api.sock` (dưới đây viết tắt là `SPIRE <lệnh>`) |
| Quyền root Vault | **Không có root token thường trực.** Lệnh quản trị chạy qua `printf '%s\n' '<lệnh vault>' \| bash vault/vault.sh root-shell`. Script tạo root token tạm bằng `generate-root` (hỏi passphrase của 3/5 mảnh Shamir) và thu hồi token ngay khi xong |
| Bí mật | Mảnh unseal, token và khóa riêng chỉ đi qua bộ nhớ laptop → SSH → stdin của `kubectl exec`. Không dán vào terminal dùng chung, không đưa vào argv, không ghi lên đĩa EC2 |
| Sơ đồ node | cp-01: control plane. wk-01 (`role=app`): service ứng dụng. wk-02 (`role=security`): Vault, Keycloak, OPA, PostgreSQL, Loki, Grafana |
| Nguồn danh tính duy nhất | [platform/identities/registry.yaml](../../platform/identities/registry.yaml). ClusterSPIFFEID, trustkit, OPA và Vault role đều phải khớp file này |

Sau mọi thủ tục, chạy `make gd8-preflight`: 17 kiểm tra, gồm node, Vault unseal, SPIRE, OPA, Keycloak, TTL diễn tập đã gỡ và số replica.

### Tra nhanh

| Tình huống | Mục |
|---|---|
| Bật/tắt lab, IP nhà đổi | §1 |
| Thêm hoặc gỡ một service | §2 |
| Đến hạn xoay KEK, chứng chỉ server, Intermediate | §3 |
| Nghi một service, khóa SVID, image, node hoặc token bị lộ | §4 |
| SPIRE Agent/Server, Vault, OPA, Keycloak, Loki sập | §5 |
| Mất cụm, cần dựng lại từ đầu | §5.8 |

---

## 1. Vận hành hằng ngày

### 1.1 Bật lab ✅ ([GD1 lab-cycle](../GD1/evidence/))
```bash
make lab-up            # bật 3 EC2, sinh lại infra/ssh_config (IP public đổi sau mỗi lần bật)
make unseal            # Vault sealed sau mỗi lần khởi động; hỏi passphrase 3/5 mảnh
make gd8-preflight     # 17 kiểm tra → docs/GD8/evidence/preflight-<TS>.txt
```
- Cụm tự phục hồi trong khoảng 5 phút (GĐ1 đo: bật 159 s, không pod lỗi sau 305 s).
- **SPIRE Server khởi động khi Vault còn sealed** thì không lấy được CA từ UpstreamAuthority. Dấu hiệu: preflight báo SPIRE lỗi, hoặc pod mới không có SVID. Cách xử lý: unseal xong rồi chạy `kubectl -n spire-server delete pod spire-server-0` ([GD2 §](../GD2/README.md)).
- Nếu SSH timeout: IP nhà đã đổi. Chạy `make lab-ip` để cập nhật rule 22/tcp theo IP hiện tại.

### 1.2 Tắt lab
```bash
make gd8-clean         # dọn pod demo (rogue/gd3-attacker, edge/gd4-user) nếu vừa demo
make gd6-down          # dọn pod/ksvc benchmark nếu vừa chạy GĐ6
make lab-down          # tắt 3 EC2 (EBS giữ nguyên; Vault sealed lại khi bật)
```

### 1.3 Theo dõi
- Grafana: `make gd8-grafana`, rồi mở http://localhost:3000, dashboard *NT2205 — Khóa, secret và audit (GĐ5)*.
  - Panel *Từ chối theo SPIFFE ID bên gọi / lý do / policy_version*: hiện danh tính nào bị chặn và vì sao.
  - *Vault: request bị từ chối theo role / đường dẫn*: hiện service nào thử dùng khóa không thuộc về nó.
  - *Lỗi điểm neo*: báo audit không ký được (thường là Vault sealed).
- Kiểm toàn vẹn log: `AUDIT_SINCE=<RFC3339> make gd5-audit`. Kết quả mong đợi là mọi chuỗi `valid`, điểm neo khớp với lần ký trong Vault audit. Nên đặt `AUDIT_SINCE` khoảng 1 giờ trở lại, vì cửa sổ mặc định (~24 giờ) làm truy vấn Loki timeout (GĐ8 §4).

---

## 2. Onboard service mới

Ví dụ: thêm `invoice-svc` vào namespace `shop`, được gọi bởi `order-svc`.

**Nguyên tắc** (I1, I5):
- Danh tính gắn với **service account + namespace (+ digest image)**, không gắn với IP, node hay nhãn pod.
- Xác thực và phân quyền tách nhau: được cấp SVID ≠ được làm gì cả. Mỗi quyền là một dòng trong policy OPA.
- Không wildcard, không prefix ID.
- Service không giữ secret tĩnh. Mọi bí mật đến từ Workload API → Vault.

### 2.1 Danh sách thay đổi (theo thứ tự)

| # | File | Thay đổi |
|---|---|---|
| 1 | [docs/GD0/identities.md](../GD0/identities.md) | Chốt SPIFFE ID `spiffe://nt2205.lab/ns/shop/sa/invoice-svc`, ai gọi nó và nó gọi ai (ma trận §3) |
| 2 | `services/invoice-svc/app.py` | Viết theo mẫu `services/report-svc/app.py` (trustkit: listener mTLS, PEP gọi OPA, Vault qua JWT-SVID, log JSON có chuỗi băm). [services/Dockerfile](../../services/Dockerfile) build bằng `--build-arg SERVICE=invoice-svc` |
| 3 | [scripts/gd3.sh](../../scripts/gd3.sh) | Thêm `invoice-svc` vào mảng `SVCS` |
| 4 | [services/k8s/gd4.yaml](../../services/k8s/gd4.yaml) | Thêm `ServiceAccount` và `Deployment`, chép từ khối report-svc trong `gd3.yaml`. Cần có: nhãn `app.kubernetes.io/name: invoice-svc` + `part-of: nt2205`; `serviceAccountName`; volume CSI `csi.spiffe.io` và ConfigMap `nt2205-registry`; `nodeSelector role=app`; `securityContext` restricted; `Service` cổng 8443. Dòng image ghi tạm `image: ghcr.io/just-vile/nt2205-invoice-svc@sha256:<64 số 0>`, vì [pin.py](../../scripts/gd3/pin.py) đòi đúng một dòng image cho mỗi service rồi mới thay bằng digest thật. **Không** mount Secret |
| 5 | [platform/deploy.sh](../../platform/deploy.sh) `c_services` | Thêm `deployment/invoice-svc` vào lệnh `rollout restart`/`rollout status`. Không làm bước này thì các lần đổi registry sau sẽ không nạp vào service mới (service chỉ đọc registry lúc khởi động) |
| 6 | [platform/identities/cluster-spiffe-ids.yaml](../../platform/identities/cluster-spiffe-ids.yaml) | Thêm một `ClusterSPIFFEID`: `namespaceSelector` shop, `podSelector` theo nhãn, `workloadSelectorTemplates` gồm `k8s:ns:shop` và `k8s:sa:invoice-svc`. Service xử lý dữ liệu nhạy cảm thì thêm `k8s:container-image:<repo>@sha256:…` như payment-svc. Khi đó phải sửa `pin.py`, vì hiện script chỉ ghim selector image cho payment-svc |
| 7 | [platform/identities/registry.yaml](../../platform/identities/registry.yaml) | Thêm `services.invoice-svc` (`spiffe_id`, `namespace`, `service_account`, `selectors`, `endpoint`, `logical_uri`), `vault.roles.invoice-svc`, và nếu cần thì `database.roles` và `keys`. Tăng `version` |
| 8 | [policies/nt2205/authz.rego](../../policies/nt2205/authz.rego) | Thêm vào map `ids`, thêm dòng `permissions` (ví dụ `P10: caller order-svc → service invoice-svc, type invoices, action create, token delegation, scope invoices:create`). Nếu đi qua sts, thêm vào `delegations`. Viết test cả allow lẫn deny trong `authz_test.rego` (ít nhất: report-svc gọi invoice-svc → `caller_not_permitted`) |
| 9 | `policies/manifest.json` | `python scripts/gd4/policy_manifest.py bump 1.1.0 "invoice-svc: P10"`. Không bump thì `make test` báo lỗi |
| 10 | `vault/policies/invoice-svc.hcl` | Least privilege: chỉ `transit/sign/audit-anchor-invoice-svc`, `auth/token/revoke-self`, và `database/creds/invoice-svc` hoặc khóa Transit riêng nếu thật sự cần. **Không** cấp gì trên `payments-kek` |
| 11 | [vault/setup.sh](../../vault/setup.sh) | Thêm `invoice-svc` vào `SERVICES`, thêm vào `spiffe_id()` nếu namespace khác `shop`. Nếu cần DB: thêm cặp `invoice-svc:<nhóm>` vào vòng lặp role và `allowed_roles` của `database/config/shop-pg`, và tạo nhóm quyền trong CSDL (GĐ5) |
| 12 | Namespace | Nếu là namespace mới: thêm vào [platform/namespaces.yaml](../../platform/namespaces.yaml) (PSA restricted) và vào vòng `for ns in shop edge security` của `c_services` (ConfigMap registry) |

### 2.2 Triển khai
```bash
make test                                  # opa test + policy_manifest check + pytest trustkit
make images                                # build 6 image → GHCR/containerd → services/images.lock → ghim digest
SKIP_DB=1 bash vault/vault.sh setup        # policy + role JWT invoice-svc (bỏ SKIP_DB nếu có DB role mới)
bash scripts/cluster.sh deploy policies    # OPA nạp policy mới (annotation kube-mgmt-status = ok)
make gd3-deploy                            # ClusterSPIFFEID + registry ConfigMap + manifest, rollout restart
```

### 2.3 Kiểm tra sau onboard
| Kiểm tra | Cách | Mong đợi |
|---|---|---|
| Entry và SVID | `SPIRE entry show -spiffeID spiffe://nt2205.lab/ns/shop/sa/invoice-svc`; log pod có sự kiện `svid_issued` | 1 entry cho mỗi pod, selector đúng |
| Pod sai SA / namespace lạ mang nhãn invoice-svc | Như AT-02 (`bash ~/gd6/remote.sh at02`, sửa nhãn) | Không có SVID, không mở cổng |
| Luồng dương | order-svc → invoice-svc | 200/201, log `authz` ghi `rule P10` + `policy_version 1.1.0` |
| Luồng âm | report-svc → invoice-svc; invoice-svc → payment-svc | 403 `caller_not_permitted` |
| Vault | invoice-svc decrypt `payments-kek` | 403 `permission denied` |
| Secret | `make gd5-secrets` | invoice-svc 0 Secret, gitleaks 0 phát hiện |
| Hồi quy | `make gd6-attacks` | D7 vẫn chặn đủ |

### 2.4 Gỡ service (offboard) ⚠
1. Xóa dòng `permissions` của service trong Rego → bump version → `bash scripts/cluster.sh deploy policies`. Bước này **có hiệu lực ngay** cho mọi request đi qua PEP.
2. `kubectl delete clusterspiffeid invoice-svc`. Entry bị xóa; SVID đã cấp còn dùng được tới `notAfter` (≤ 1 giờ, xem §4.1).
3. `printf '%s\n' 'vault delete auth/jwt/role/invoice-svc' 'vault lease revoke -prefix database/creds/invoice-svc' | bash vault/vault.sh root-shell`.
4. Xóa Deployment và Service. Gỡ khỏi `registry.yaml`, `setup.sh`, `SVCS`, `deploy.sh`. Chạy `make gd3-deploy`.

---

## 3. Xoay vòng credential

### 3.1 Bảng credential

| Credential | Ai cấp | Thời hạn | Xoay | Thao tác | Kiểm chứng |
|---|---|---|---|---|---|
| X.509-SVID (P-256) | SPIRE Agent | 1 h | Tự động ở ½ TTL, service nạp nóng | Không cần. Muốn rút ngắn: `ttl` trên ClusterSPIFFEID | ✅ AT13-02: xoay ở 0,50 TTL, 0 lỗi mTLS |
| JWT-SVID (ES256) | SPIRE Server | 5 min | Tự động | — | ✅ SD-06 |
| CA X.509 của SPIRE | Vault `pki_int` (UpstreamAuthority) | 24 h | Tự động; **cần Vault unsealed** | — (§5.3 nếu Vault sập lâu) | ✅ GĐ2 |
| Khóa ký JWT-SVID | SPIRE Server, KeyManager `memory` | tới khi Server restart | Sinh mới mỗi lần Server khởi động | — (§5.2) | ✅ SD-06: Agent chuyển kid mới sau 81,8 s |
| Token ủy quyền (RFC 8693) | sts, ký bằng Transit `sts-signing` | 120 s | Mỗi request | — | ✅ D5 |
| Token Vault của service | Vault `auth/jwt` | 10 min, không gia hạn | Đăng nhập lại bằng JWT-SVID | — | ✅ GĐ5 |
| User PostgreSQL động | Vault `database/` | lease 15 min, tối đa 1 h | Tự động | Khẩn cấp: §3.3 | ✅ DB-10 (10/10) |
| `payments-kek` (AES-256-GCM96, derived) | Vault Transit | không hết hạn | **Tay** | §3.2 | ✅ ROT (18/18) |
| `vault_admin` (Vault → PostgreSQL) | Vault | — | `database/rotate-root/shop-pg` | `printf '%s\n' 'vault write -f database/rotate-root/shop-pg' \| bash vault/vault.sh root-shell` | ✅ chạy lúc setup |
| `sts-signing` (ECDSA P-256) | Vault Transit | — | Tay | §3.5 | ⚠ |
| `audit-anchor-<svc>` (Ed25519) | Vault Transit | — | Tay | §3.5 | ⚠ |
| Chứng chỉ server: `opa-tls`, `keycloak-tls`, `gateway-edge-tls`, `pg-server-tls` | `pki_int` | 90 ngày, **hết hạn 14/03/2027** | Tay | §3.4 | ✅ cấp ở GĐ4/GĐ5; gia hạn ⚠ |
| Chứng chỉ listener Vault `vault-tls` | `pki_int` | 90 ngày, **hết hạn 10/03/2027** | Tay | `bash vault/vault.sh tls` (tự khởi động lại vault-0 và unseal) | ✅ GĐ2 |
| Intermediate `pki_int` (P-256, nameConstraints `URI:nt2205.lab`) | Root offline | 365 ngày, **hết hạn 08/12/2027** | Tay | §3.6 | ⚠ |
| Root CA (P-384, SoftHSM2) | — | hết hạn 05/12/2036 | — | Ngoài phạm vi lab | — |
| Mảnh unseal (Shamir 5/3) | `vault operator init` | — | `vault operator rekey` | Chưa có script | ⚠ |
| Token người dùng Keycloak | Keycloak | 300 s | Tự động | Thu hồi: đóng session trong admin console | — |
| Secret tĩnh của nền tảng (Keycloak DB, k3s, Grafana) | Helm/k3s | — | — | Rủi ro còn lại R-11 ([10-evaluation](../GD7/10-evaluation.md)) | — |

Ngày hết hạn được đọc từ cụm ngày 15/12/2026. Mọi chứng chỉ server đều còn hạn qua buổi bảo vệ (02/2027).

### 3.2 Xoay `payments-kek` ✅ ([GD5 §](../GD5/README.md), cảnh 9 GĐ8)
```bash
make rotate-kek        # ≈ 85 s; kết quả: docs/GD5/evidence/raw/rotate-<TS>.jsonl (có thể đặt GD5_EVID=<thư mục>)
```
Script thực hiện:
1. Đếm bản ghi theo `kek_version`, lưu `sha256(ct)` (ROT-01…03).
2. `transit/keys/payments-kek/rotate` (ROT-10). Từ đây mọi lần wrap dùng vN+1.
3. Job rewrap chạy với SA, nhãn và image của payment-svc (cùng SVID, role Vault, user DB), gọi `transit/rewrap` theo context từng bản ghi. DEK không rời Transit.
4. **Retire**: `min_decryption_version = min_encryption_version = latest` (ROT-20).
5. Kiểm sau xoay (ROT-21…26).

**Đạt khi** mọi dòng ĐẠT, đặc biệt ROT-14 (`failed=0`) và ROT-15 (ciphertext không đổi, mọi bản ghi lên vN+1).

> **Cảnh báo:** bước retire (4) chạy ngay sau bước rewrap (3); script **không dừng lại** nếu ROT-14/15 trượt.
>
> Nếu ROT-14/15 TRƯỢT, các bản ghi còn ở phiên bản cũ sẽ không giải được nữa. Hạ lại ngưỡng để đọc được ⚠ (Vault giữ các phiên bản cũ cho tới khi `trim`):
> ```bash
> printf '%s\n' 'vault write transit/keys/payments-kek/config min_decryption_version=<vN> min_encryption_version=0' | bash vault/vault.sh root-shell
> ```
> Sau đó tìm nguyên nhân (log Job `payment-svc-rewrap-*`), chạy rewrap lại, rồi mới `bash vault/vault.sh rotate-kek retire`.
>
> Hệ quả của retire, đúng thiết kế: bản sao lưu DB cũ hơn lần xoay không còn đọc được (ROT-26 `vault_key_version_disallowed`). Cần quyết định có giữ bản sao lưu cũ hay không **trước khi** xoay.

Xem phiên bản hiện tại: `bash vault/vault.sh kek-status`.

### 3.3 Thu hồi credential DB (khẩn cấp) ✅ DB-10
```bash
bash vault/vault.sh lease-revoke payment-svc   # vault lease revoke -prefix database/creds/payment-svc
# hoặc cả drill có kiểm trước/sau:
make gd5-dbcreds
```
Kết quả: user động bị DROP, phiên đang mở bị cắt, và thanh toán kế tiếp vẫn 201 vì service tự xin user mới. Kiểm: không còn user `v-payment-svc-*` quá hạn (`make gd5-dbcreds`, DB-1x).

### 3.4 Gia hạn chứng chỉ server (trước 14/03/2027) ⚠
```bash
bash vault/vault.sh tls-svc opa keycloak gateway postgres   # cấp mới từ pki_int, ghi đè Secret *-tls
```
`tls-svc` chỉ ghi Secret, **không** khởi động lại thành phần. Sau đó cần:
- OPA, Keycloak: `bash scripts/cluster.sh deploy opa keycloak`;
- gateway: `kubectl -n edge rollout restart deploy/gateway`;
- PostgreSQL: CNPG tự nạp Secret; kiểm bằng `make gd5-verify`.

Client tin Root offline nên không phải đổi trust bundle. Kiểm: `make gd8-preflight`, `make gd4-verify`, `make gd5-verify`.

### 3.5 Xoay `sts-signing` / `audit-anchor-<svc>` ⚠
```bash
printf '%s\n' 'vault write -f transit/keys/sts-signing/rotate' | bash vault/vault.sh root-shell
```
- **sts-signing:** trước khi xoay, xác nhận `/jwks` của sts trả về mọi phiên bản còn hiệu lực. Nếu không, token ký bằng phiên bản cũ (sống ≤ 120 s) sẽ bị từ chối trong tối đa 120 s. Chạy `make gd4-verify` ngay sau khi xoay.
- **audit-anchor-\<svc\>:** xoay khi nghi service đó bị chiếm (§4). Lần kiểm audit sau phải tải lại khóa công khai (`gd5-audit` tự gọi `vault.sh anchor-keys`, lấy mọi phiên bản).

### 3.6 Phát hành lại Intermediate `pki_int` (trước 08/12/2027) ⚠
`vault.sh pki` bỏ qua nếu `pki_int` đã có Intermediate đã ký. Nhánh `FORCE=1` nằm trong script chạy bên trong vault-0, nên hiện **không truyền được từ laptop**: cần sửa script trước khi dùng.

Các bước:
1. CSR mới trong Vault (`intermediate/generate/internal`).
2. Root offline ký (`pki/root-ca.sh sign`, WSL, SoftHSM2).
3. Nạp chain.
4. Đặt issuer mặc định mới.
5. `kubectl -n spire-server delete pod spire-server-0` để SPIRE xin CA mới từ issuer mới.
6. Cấp lại chứng chỉ server (§3.4) và `vault.sh tls`.

Bundle là Root nên SVID cũ vẫn hợp lệ tới khi hết hạn. Kiểm: `make pki-verify`, `make gd2-verify`.

---

## 4. Xử lý lộ identity

### 4.1 Hiểu giới hạn trước khi hành động
- **Không có CRL/OCSP cho SVID.** Xóa entry chỉ ngăn cấp SVID *mới*. SVID đã cấp vẫn qua mTLS tới `notAfter`, tối đa **1 giờ** với TTL mặc định.
  - AT-13 (TTL diễn tập 2 phút) đo được: Workload API ngừng cấp sau 4,3 s; mTLS bị từ chối `cert_expired` sau 118,5 s (≤ TTL 120 s).
  - Như vậy **revocation-to-deny ≈ thời gian còn lại của SVID**.
- **OPA chặn nhanh hơn chờ SVID hết hạn.** Policy theo SPIFFE ID áp lên mọi request nghiệp vụ, kể cả khi bên gọi còn SVID hợp lệ. Xóa quyền của ID đó có hiệu lực sau khi kube-mgmt nạp policy (vài giây). Nhưng OPA **không** chặn được bắt tay mTLS thuần, ví dụ `/healthz`, và không chặn được việc service bị chiếm dùng token Vault nó đang giữ (≤ 10 phút).
- **Token Vault và lease DB** của service bị chiếm phải thu hồi riêng.

### 4.2 Phân loại

| Lộ cái gì | Ví dụ | Bề mặt | Thủ tục |
|---|---|---|---|
| Một workload bị chiếm (RCE trong pod) | payment-svc | SVID + token Vault + user DB + quyền Transit của nó | §4.3 đầy đủ |
| Khóa riêng của SVID bị lấy ra khỏi pod | Kẻ tấn công giữ cert + key | mTLS và chữ ký RFC 9421 với ID đó tới `notAfter` | §4.3 bước 1–3, 6 |
| Image bị thay | Push image độc cùng tag | payment-svc: selector digest → **không có SVID** (AT-02/AT-03). Service khác: chỉ có selector ns + sa | §4.4 |
| Node bị chiếm | root trên wk-01 | Mọi SVID trên node, SA token, Agent (R-02) | §4.5 |
| Token Vault / user DB lộ (log, dump) | — | Theo policy của service đó, ≤ 10 phút / ≤ 1 giờ | §4.3 bước 4–5 |
| Token người dùng / token ủy quyền | — | ≤ 300 s / ≤ 120 s; token ủy quyền gắn `cnf x5t#S256` với SVID của order-svc | Thường chỉ chờ hết hạn; đóng session Keycloak |

### 4.3 Thủ tục cho một workload (ví dụ payment-svc)

| # | Mục tiêu | Lệnh | Hiệu lực | Kiểm chứng |
|---|---|---|---|---|
| 0 | Giữ bằng chứng | `bash ~/gd6/remote.sh logs <SINCE>` hoặc `AUDIT_SINCE=… make gd5-audit`; `kubectl -n shop logs <pod> -c app > …` | — | Chuỗi băm còn hợp lệ: có thể tin log *trước* thời điểm bị chiếm |
| 1 | Chặn quyền nghiệp vụ | Xóa hoặc vô hiệu các dòng `permissions` có `caller`/`service` là ID đó, bump version, `bash scripts/cluster.sh deploy policies` | Vài giây | ⚠ (cơ chế nạp policy ✅ GĐ4) |
| 2 | Ngừng cấp danh tính mới | `kubectl delete clusterspiffeid payment-svc` | Entry mất < 1 s; Agent ngừng cấp X.509 và JWT-SVID sau ~4 s | ✅ AT13-03 |
| 3 | Rút ngắn cửa sổ SVID cũ | Không thu hồi được. Thay vào đó, **xóa pod** để khóa trong RAM biến mất. Nếu khóa đã bị lấy ra ngoài thì chỉ còn chờ `notAfter` (≤ 1 giờ); tính thời điểm này từ `SPIRE entry show` / log `svid_issued` | ≤ TTL | ✅ AT13-04 (118,5 s ở TTL 120 s) |
| 4 | Chặn đăng nhập Vault | `printf '%s\n' 'vault delete auth/jwt/role/payment-svc' \| bash vault/vault.sh root-shell` | Ngay | ⚠ |
| 5 | Thu hồi token Vault + lease DB | `printf '%s\n' 'vault lease revoke -prefix auth/jwt/login' \| bash vault/vault.sh root-shell` (thu hồi token **mọi** service; service sạch tự đăng nhập lại bằng JWT-SVID), rồi `bash vault/vault.sh lease-revoke payment-svc` | Ngay | Lease DB ✅ DB-10; token ⚠ |
| 6 | Xoay khóa nó từng chạm tới | `make rotate-kek`: payments-kek không export được, nên kẻ tấn công chỉ *dùng* được Transit làm oracle trong lúc còn token. Xoay giúp cô lập phiên bản. Xoay `audit-anchor-payment-svc` (§3.5) để mốc ký sau sự cố là khóa mới | — | ✅ / ⚠ |
| 7 | Điều tra | Grafana: *Vault: request theo role và đường dẫn* (decrypt bất thường), *Dùng KEK theo thao tác / phiên bản*. Loki: sự kiện `key_use`, `authz` của ID đó. Đối chiếu Vault audit ↔ điểm neo (`vault_sign_without_app_anchor` = log bị cắt) | — | ✅ GĐ5 9/9 kiểu sửa |
| 8 | Phục hồi | Build lại image sạch (`make images`, digest mới), `kubectl apply -f platform/identities/cluster-spiffe-ids.yaml`, `SKIP_DB=1 bash vault/vault.sh setup` (tạo lại role), khôi phục policy, `make gd3-deploy` | Phục hồi danh tính 3,5–3,7 s sau apply | ✅ AT13-05 |
| 9 | Xác nhận | `make gd8-preflight`, `make gd5-verify`, `make gd6-attacks` | — | — |

Để tập lại phần đo của bước 2–3 và 8 với TTL ngắn: `make gd8-scene N=9`, hoặc `GD8_REVOKE_TTL=5m make gd8-scene N=9` cho giống GĐ6. Trap của script khôi phục ClusterSPIFFEID và gỡ TTL kể cả khi bị Ctrl+C.

### 4.4 Image bị thay ⚠
- **payment-svc:** pod chạy image có digest khác không attest được (selector `k8s:container-image`), nên không có SVID và không mở cổng. Xác nhận bằng `SPIRE entry show` và sự kiện `svid_wait` trong log pod. Khôi phục: `kubectl -n shop delete pod` để Knative kéo lại image theo digest đã ghim.
- **Service khác:** chỉ có selector ns + sa. Image độc chạy dưới đúng SA sẽ nhận SVID. Manifest ghim digest (`images.lock`), nên phải có người sửa Deployment, tức là có quyền K8s (R-02/R-11). Xử lý như §4.3, rồi cân nhắc thêm selector digest cho service đó (§2.1 #6).

### 4.5 Node bị chiếm ⚠ (R-02 — ngoài giả định an toàn)
Kết luận của báo cáo giả định kernel node, SPIRE Server và Vault không bị chiếm. Khi node bị chiếm:
1. Cô lập node: `kubectl cordon wk-01 && kubectl drain wk-01 --ignore-daemonsets --delete-emptydir-data`, rồi dừng EC2 (console hoặc `aws ec2 stop-instances`).
2. Thu hồi Agent: `SPIRE agent list`, sau đó `SPIRE agent ban -spiffeID <ID agent của wk-01>` (ban để Agent không attest lại bằng chính SA token).
3. Mọi workload từng chạy trên node đó: §4.3 bước 4–6 (token Vault, lease DB, khóa).
4. Dựng lại node từ AMI sạch: `terraform` + `make k3s` (join), rồi bỏ ban, hoặc dùng Agent ID mới.
5. Nếu là **cp-01**: khóa CA k3s, khóa ký SA token và `encryption-config` nằm trên đĩa (R-11), nên coi như toàn bộ cụm bị lộ. Đi tới §5.8 dựng lại, đổi mảnh unseal (`rekey`) và xoay mọi khóa Transit.

---

## 5. Khôi phục

### 5.1 SPIRE Agent ngừng trên một node ✅ AT-05
- **Ảnh hưởng:** service đang chạy vẫn phục vụ, vẫn cùng serial (AT05-10/12). Pod **mới** trên node đó không có SVID và không mở cổng (AT05-11: thử 255 lần trong 51 s). Fail-closed.
- **Khôi phục:** `kubectl -n spire-system get ds spire-agent -o wide`. Nếu pod Agent không chạy thì `kubectl -n spire-system delete pod <agent trên node>`. Nếu đã patch affinity (diễn tập) thì `kubectl -n spire-system patch ds spire-agent --type=json -p '[{"op":"remove","path":"/spec/template/spec/affinity"}]'`.
- **Kết quả đo:** pod nhận SVID và mở cổng sau 3,0 s (AT05-13).
- **Phải xử lý trong:** < 30 phút (½ TTL X.509-SVID), trước khi SVID của các pod trên node cần xoay.

### 5.2 SPIRE Server ngừng ✅ `spire-down` (SD-01…06)
- **Ảnh hưởng:**
  - mTLS giữa service đã có SVID vẫn chạy (SD-01).
  - JWT-SVID cho audience **mới** không cấp được (SD-02); audience `vault` đã cache vẫn đăng nhập Vault được (SD-06: 34/34).
  - Pod mới không có danh tính (SD-03).
- **Khôi phục:**
  ```bash
  kubectl -n spire-server scale sts spire-server --replicas=1
  kubectl -n spire-server rollout status sts/spire-server --timeout=300s
  ```
  Vault phải **unsealed**, vì Server xin CA từ `pki_int`. Pod mới nhận SVID và mở cổng (SD-04).
- **Sau khi chạy lại:** KeyManager `memory` sinh khóa JWT **mới**. Một lần diễn tập thấy Vault từ chối đăng nhập khoảng **46 s** (`error verifying token signature`) cho tới khi tải lại JWKS; các lần đo sau là 0 s. Service tự phục hồi. Nếu kéo dài, xóa pod OIDC Discovery Provider: `kubectl -n spire-server delete pod -l app.kubernetes.io/name=spiffe-oidc-discovery-provider` ⚠.
- **Phải xử lý trong:** < ½ TTL X.509-SVID (30 phút) để việc xoay SVID không bị gián đoạn; tuyệt đối trước khi SVID hết hạn (1 giờ).
- **Mất datastore** (PV `platform/spire/datastore-pv.yaml`): entry được spire-controller-manager tạo lại từ ClusterSPIFFEID (`make gd3-deploy`); Agent attest lại bằng `k8s_psat`.

### 5.3 Vault sealed hoặc ngừng ⚠ (sealed sau khởi động ✅ GĐ1)

**Ảnh hưởng** (suy từ thiết kế; đều fail-closed: mất khả dụng chứ không mất an toàn):

| Thành phần | Hành vi |
|---|---|
| payment-svc | 503 `vault_sealed_or_unavailable`; không wrap/unwrap DEK nên không ghi/đọc thanh toán |
| sts | Không ký được token ủy quyền nên luồng đặt hàng dừng ([GD4 §](../GD4/README.md)) |
| DB | User động hiện tại sống tới hết lease (≤ 15 phút), sau đó service không có user mới |
| Audit | Service vẫn ghi log và chuỗi băm; điểm neo báo `audit_anchor_error`, lần neo sau phủ phần còn thiếu |
| SPIRE | CA hiện tại (24 h) vẫn ký SVID. Server xoay CA ở ½ TTL nên **Vault phải trở lại trước khi CA SPIRE hết hạn** (≤ 24 h kể từ lần xoay CA cuối), nếu không mọi SVID mới sẽ hỏng |

**Khôi phục:**
```bash
make vault-status                                          # Sealed: true? Pod vault-0 có chạy không?
kubectl -n security get pod vault-0 -o wide                # nếu CrashLoop: xem log, đĩa wk-02
make unseal                                                # 3/5 mảnh
kubectl -n spire-server delete pod spire-server-0          # chỉ khi Server đã khởi động lúc Vault sealed
make gd8-preflight && make gd5-verify
```
- Token Vault trong RAM của service đã hết hạn thì service tự đăng nhập lại bằng JWT-SVID.
- **Mất storage Vault**: không khôi phục được khóa Transit (exportable=false, không backup bản rõ). Dữ liệu thanh toán đã mã hóa coi như mất (crypto-shred). Dựng lại theo §5.8. Đây là đánh đổi có chủ đích; ghi trong [10-evaluation](../GD7/10-evaluation.md).
- **Mất mảnh unseal** (> 2/5): không unseal được nữa, nên xử lý như mất storage.

### 5.4 OPA ngừng ✅ AT-09
- **Ảnh hưởng:** mọi request nghiệp vụ trả 403 `pdp_timeout`/`pdp_unavailable`, kể cả khi token và SVID hợp lệ (fail-closed, timeout 1 s). sts cũng từ chối đổi token (503).
- **Khôi phục:**
  ```bash
  kubectl -n security scale deployment/opa-opa-kube-mgmt --replicas=1
  kubectl -n security rollout status deployment/opa-opa-kube-mgmt --timeout=180s
  kubectl -n security get cm nt2205-authz -o jsonpath='{.metadata.annotations.openpolicyagent\.org/kube-mgmt-status}'   # phải chứa ok
  ```
  Nếu policy lỗi cú pháp, kube-mgmt-status báo lỗi: sửa Rego rồi chạy `make test` và `bash scripts/cluster.sh deploy policies`.

### 5.5 Keycloak ngừng ⚠
Người dùng không lấy được token mới, nên gateway trả 401/403. Token đã cấp còn dùng được tới hết hạn (≤ 300 s), vì service kiểm bằng JWKS đã cache. Khôi phục: `bash scripts/cluster.sh deploy keycloak` (realm từ [keycloak/realm-nt2205.json](../../keycloak/realm-nt2205.json)), rồi `make gd4-verify`.

### 5.6 Loki / Alloy ngừng
- Service vẫn chạy và log nằm ở stdout của pod; **log bị mất nếu pod tắt trước khi Alloy gửi đi**. GĐ5 đã gặp đúng trường hợp này, và đối chiếu Vault audit đã phát hiện ra.
- Khôi phục: `bash scripts/cluster.sh deploy observability`, rồi `make gd5-audit`. Một khoảng thiếu log sẽ hiện thành `vault_sign_without_app_anchor`; ghi lại khoảng đó, không sửa log.

### 5.7 PostgreSQL ngừng
`kubectl -n data get cluster pg` (CNPG). Service trả lỗi DB (`db_wait`), không ghi dữ liệu dở dang. Khôi phục: `bash scripts/cluster.sh deploy postgres`. Nếu khôi phục từ backup cũ hơn lần retire KEK, các bản ghi đó không giải được (§3.2).

### 5.8 Dựng lại toàn bộ từ đầu ⚠ (từng thành phần ✅ GĐ1–GĐ5)
```bash
make lab-up
make rebuild     # k3s-reset → k3s → deploy nền tảng → vault init/unseal/pki/tls/spire → SPIRE → setup → OPA/Keycloak → images → services → smoke
make gd5-platform gd5-deploy      # rebuild dừng ở mức GĐ4: thêm PostgreSQL/Vault GĐ5, dashboard
make test && make gd8-preflight && make gd6-attacks
```
- `make rebuild` **xóa toàn bộ dữ liệu cụm, kể cả Vault** (mảnh unseal và khóa Transit mới). Mảnh unseal mới được mã hóa trên laptop.
- Root CA giữ nguyên (SoftHSM2 trên laptop), nên chứng chỉ trong `pki/certs/` vẫn hợp lệ.
- Kế hoạch ghi `make up && make test`, nhưng repo không có target `up`; chuỗi lệnh trên là tương đương ([README §6](README.md)).
- Dựng lại từ **máy sạch** (clone mới, chưa có `infra/terraform.tfvars`, `pki/`, mảnh unseal) chưa được kiểm; đây là việc còn lại của GĐ8.

---

## 6. Sau buổi bảo vệ
1. Xuất bằng chứng cuối: `make gd6-report`, `make gd7`. Commit `evidence/` và `docs/`.
2. (Tùy chọn) snapshot EBS nếu cần giữ lab. Snapshot chứa storage Vault (đã mã hóa barrier) và khóa k3s (R-11): giữ ở chế độ private.
3. `make lab-down`, `make infra-plan`, rồi `make infra-destroy`. Kiểm trong console rằng EBS, EIP và snapshot không còn tính phí.
4. Giữ trên laptop: `pki/` (Root trong SoftHSM2), mảnh unseal đã mã hóa. Nếu lab không dựng lại nữa thì xóa chúng.
