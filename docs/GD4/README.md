# GĐ4 — Phân quyền và ủy quyền: báo cáo hoàn thành

Ngày thực hiện: 14/12/2026 (làm sớm so với lịch). Trạng thái: **hoàn thành**, một việc cần làm tay (package GHCR `nt2205-sts`, §9). Track E, F.

## 1. Sản phẩm đầu ra

| Sản phẩm (theo kế hoạch) | Vị trí | Trạng thái |
|---|---|---|
| Policy Rego **có version** trên (caller_spiffe_id, resource, action, tenant, context) + `opa test` | [policies/nt2205/](../../policies/nt2205/), [manifest.json](../../policies/manifest.json) | ✅ `policy_version` 1.0.0, **38/38** `opa test`, `opa check --strict` |
| PEP gọi OPA, **fail-closed** | [trustkit/pep.py](../../services/trustkit/trustkit/pep.py), `Runtime.authorize()` trong [service.py](../../services/trustkit/trustkit/service.py) | ✅ AT-09 (OPA 0 pod / bị chặn mạng) |
| STS Python theo **RFC 8693**: `sub`, `act`, `aud`, scope thu hẹp, **TTL 2 phút**, **ký bằng Vault Transit** | [services/sts/](../../services/sts/app.py), [trustkit/sts.py](../../services/trustkit/trustkit/sts.py), [vault/setup.sh](../../vault/setup.sh) | ✅ ES256, `transit/sign/sts-signing` (khóa không export được), `cnf` gắn chứng chỉ actor |
| Realm Keycloak lưu dạng **JSON export** | [keycloak/realm-nt2205.json](../../keycloak/realm-nt2205.json) (nguồn nạp), [realm-nt2205.export.json](../../keycloak/realm-nt2205.export.json) (export realm đang chạy) | ✅ không secret/credential/khóa (`keycloak/realm.sh check`) |
| Test **authenticated-but-unauthorized** | `make gd4-tests` ([scripts/gd4/](../../scripts/gd4/)) | ✅ AT08-01…07: SVID hợp lệ, 403 + lý do + `policy_version` |
| **Token ủy quyền** + test leo quyền | `make gd4-verify`, `make gd4-tests` | ✅ AT-10, AT-11 (17 ca) |
| **Log D4, D5 tái dựng chuỗi gọi** | [evidence/D4_authz.csv](../../evidence/D4_authz.csv), [evidence/D5_delegation.csv](../../evidence/D5_delegation.csv), [evidence/chain-*.txt](evidence/) | ✅ user → gateway → order-svc → sts → payment-svc theo `trace_id`, kèm quyết định, `policy_version`, serial SVID |

Điều kiện hoàn thành trong kế hoạch: *log D4/D5 tái dựng được chuỗi user → order-svc → payment-svc kèm quyết định và policy version.* Đạt: **63/63** ca trong cụm (9 luồng dương + 44 phân quyền/ủy quyền + 10 fail-closed), mỗi quyết định PEP có một dòng D4 (55 dòng), mỗi bước ủy quyền một dòng D5 (65 dòng), mọi dòng gắn được vào ca test qua `trace_id`; trích §7.4.

## 2. Luồng gọi và nơi quyết định

```text
user (Keycloak, ES256)                                     OPA (PDP, policy 1.0.0, TLS pki_int)
  │ access token: aud=order-svc, scope, tenant                   ▲ ▲ ▲ ▲ ▲   POST /  (mỗi request)
  ▼                                                              │ │ │ │ │
gateway :9443 (TLS pki_int) ══mTLS══▶ order-svc ─PEP(P1)─────────┘ │ │ │ │
                                        │  RFC 8693 (mTLS, actor_token = JWT-SVID aud sts)
                                        ├──────────────▶ sts ─PEP(P7)┘ │ │   ký: Vault Transit sts-signing
                                        │◀── token ủy quyền (sub=alice, act=order-svc, aud=payment-svc,
                                        │      scope=payments:create, exp=iat+120, cnf=x5t#S256 cert order-svc)
                                        ├══mTLS══════════════════════▶ payment-svc ─PEP(P4)┘ │  (direct)
                                        └══mTLS══▶ gateway :8443 ─PEP(P6)───────────────────┘  (proxy, RFC 9421
                                                   ──HTTP──▶ Kourier ──▶ payment-svc             phủ Authorization)
```

| Bước | Xác thực (GĐ2–3) | Phân quyền (GĐ4) |
|---|---|---|
| user → gateway :9443 | TLS server (chứng chỉ `pki_int`, CN `gateway.edge.svc`); bắt buộc `Authorization: Bearer` | — (gateway chỉ chuyển tiếp, sinh `traceparent` nếu thiếu) |
| gateway → order-svc | mTLS exact ID; token Keycloak: chữ ký ES256 (JWKS Keycloak qua TLS), `iss`, `typ=Bearer`, `aud ∋ order-svc`, `azp ∈ {shop-web, shop-cli}`, không `act` | PEP: P1 `orders:create` cần scope `orders:create`, `tenant` |
| order-svc → sts | mTLS exact ID; `actor_token` (JWT-SVID aud = sts) `sub` = SPIFFE ID mTLS | sts tự kiểm + PEP: P7 + bảng `delegations` |
| order-svc → payment-svc | mTLS (direct) hoặc RFC 9421 + JWT-SVID (proxy); token ủy quyền (§5.4) | PEP: P4 `payments:create` cần token ủy quyền, `actor` = caller, scope |
| order-svc → gateway route `/payments` | mTLS | PEP: P6 `route /payments forward` chỉ order-svc |

Registry v3 ([registry.yaml](../../platform/identities/registry.yaml)): **xác thực tách khỏi phân quyền.** GĐ3 để `allowed_callers` trong registry (listener từ chối ngay ở TLS); GĐ4 bỏ danh sách đó: listener chấp nhận mọi workload *đã đăng ký* (exact ID, cùng trust domain), còn "ai được gọi gì" chỉ do OPA quyết (I5, một nguồn sự thật, có version). Hệ quả cho GĐ3 ở §8.

## 3. Policy Rego (Track E)

- `package nt2205.authz` ([authz.rego](../../policies/nt2205/authz.rego)); [main.rego](../../policies/nt2205/main.rego) đặt `system.main` = `decision`, PEP gọi `POST /` — endpoint duy nhất OPA cho gọi không cần token quản trị (`authz` bật trong [values.yaml](../../platform/opa/values.yaml): `/v1/*` cần token, kiểm `401` cho `GET /v1/policies`, `PUT /v1/policies`).
- Input: `caller_spiffe_id` (đã xác thực), `subject`, `actor`, `resource{service,type,id,owner_tenant}`, `action`, `tenant`, `context{authn, trace_id, service, token{kind,verified,scopes}, exchange{…}}`. PEP chỉ đưa vào dữ kiện **đã kiểm** (token đã xác minh; `verified=false` → từ chối `token_unverified`).
- Output luôn là object: `{allow, reason, policy_version, rule[, granted_scopes]}`. Mặc định từ chối; lý do là **kiểm tra đầu tiên trượt** theo thứ tự cố định: `input_invalid` → `caller_unknown` → `caller_not_permitted` → `policy_ambiguous` → `token_required` → `token_unverified` → `subject_missing` → `actor_mismatch` / `actor_unexpected` → `scope_insufficient` → `tenant_missing` / `tenant_mismatch` → `exchange_*`.
- Ma trận (mỗi dòng một quyền, `rule` ghi vào log):

| Rule | Caller → resource : action | Token cần |
|---|---|---|
| P1 / P2 | gateway → order-svc/orders : create / read | user, scope `orders:create`, `tenant` (= `owner_tenant` khi đọc) |
| P3 | gateway → report-svc/reports : read | user, `reports:read` |
| P4 / P5 | order-svc → payment-svc/payments : create / read | **delegation**, `actor` = order-svc, `payments:create` / `payments:read` |
| P6 | order-svc → gateway/route `/payments` : forward | — (token kiểm ở payment-svc) |
| P7 | order-svc → sts/token : exchange | user; `audience` + scope ⊆ `delegations["order-svc"]["payment-svc"]` = {payments:create, payments:read} ∩ scope token gốc |
| P8 / P9 | payment-svc / order-svc → sts/jwks : read | — |

- **Version**: `policy_version := "1.0.0"` trong Rego + [manifest.json](../../policies/manifest.json) (SHA-256 của file được nạp). `scripts/gd4/policy_manifest.py check` (trong `make test`) từ chối khi Rego đổi mà không bump version. Triển khai: `deploy.sh policies` → ConfigMap `nt2205-authz` (nhãn `openpolicyagent.org/policy=rego`, annotation version + sha256) → kube-mgmt nạp, chờ `kube-mgmt-status` = ok.
- OPA phục vụ TLS 1.3 bằng chứng chỉ `pki_int` (`vault.sh tls-svc opa`, CN `opa-opa-kube-mgmt.security.svc`); PEP kiểm bằng bundle SVID (Root) + hostname (`ServerTLS`, [servers.py](../../services/trustkit/trustkit/servers.py)).

## 4. PEP fail-closed

[pep.py](../../services/trustkit/trustkit/pep.py) — **chỉ cho phép khi** HTTP 200, `Content-Type` JSON, body là object, `allow` là `true` kiểu bool (không chấp nhận `"true"`, `1`), `policy_version` là chuỗi khác rỗng. Mọi trường hợp khác là từ chối với lý do riêng: `pdp_timeout` (1 s, cấu hình `pdp.timeout_s`), `pdp_unavailable` (kết nối bị từ chối), `pdp_tls_untrusted`, `pdp_http_<mã>`, `pdp_no_decision` (OPA trả `{}` khi chưa nạp policy), `pdp_malformed`, `pdp_error`. Không cache quyết định, không "cho qua khi lỗi". Service không cấu hình PDP → `pdp_not_configured` (từ chối). Phản hồi từ chối: `403 {"error":"forbidden","reason","policy_version","rule"}`; sts trả `503 temporarily_unavailable` khi PDP lỗi (RFC 6749 §5.2) và không phát token. Mỗi quyết định ghi sự kiện `authz` (D4) với `caller`, `caller_serial`, `authn`, `subject`, `actor`, `tenant`, `resource`, `action`, `token_kind`, `scopes`, `decision`, `reason`, `policy_version`, `rule`, `pdp_ms`, `trace_id`.

## 5. STS — RFC 8693 (Track F)

### 5.1 Yêu cầu

`POST https://sts.security.svc:8443/token` qua mTLS (exact ID), `application/x-www-form-urlencoded` ≤ 32 KB: `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`, `subject_token` (access token Keycloak, `subject_token_type=…:access_token`), `actor_token` (JWT-SVID của bên gọi, aud = sts, `actor_token_type=…:jwt`), **đúng một** `audience`, `scope` bắt buộc; `resource` bị từ chối; tham số lặp → `invalid_request`. Phản hồi: `access_token`, `issued_token_type=…:access_token`, `token_type=Bearer`, `expires_in=120`, `scope`; `Cache-Control: no-store`.

### 5.2 Kiểm tra theo thứ tự ([sts.py](../../services/trustkit/trustkit/sts.py))

1. Tham số (trên). 2. **Actor**: JWT-SVID hợp lệ theo bundle SPIRE, aud = sts, `sub` = SPIFFE ID của kết nối mTLS (không thì `actor_mismatch` — token actor bị đánh cắp vô dụng). 3. **Subject**: token Keycloak như §2 nhưng `aud` phải chứa **chính bên gọi** (token người dùng gửi cho order-svc chỉ order-svc đổi được); có `tenant`. 4. **Không khuếch đại**: scope xin ⊆ scope token gốc (`scope_exceeds_subject`). 5. **PDP** (P7 + `delegations`): audience được phép, scope ủy quyền được (`exchange_target_not_allowed`, `exchange_scope_not_delegable`, `caller_not_permitted`); `granted_scopes` từ OPA phải đúng bằng scope xin. 6. Ký. 7. **Tự xác minh** token vừa ký bằng JWKS Transit trước khi trả.

### 5.3 Token ủy quyền

```text
header  {"alg":"ES256","typ":"nt2205-delegation+jwt","kid":"c3ClDU3LIQpyDKUILPGn8n8vyigu987YGj_5rRS05Mg"}
claims  {"iss":"spiffe://nt2205.lab/ns/security/sa/sts", "sub":"<Keycloak sub của alice>", "preferred_username":"alice",
         "act":{"sub":"spiffe://nt2205.lab/ns/shop/sa/order-svc"}, "aud":"spiffe://nt2205.lab/ns/shop/sa/payment-svc",
         "scope":"payments:create", "tenant":"t-alpha", "iat":…, "nbf":…, "exp":iat+120, "jti":"<128 bit>",
         "cnf":{"x5t#S256":"<SHA-256 chứng chỉ X.509-SVID order-svc đang dùng trên kết nối mTLS tới sts>"}}
```

Ký: sts đăng nhập Vault bằng **JWT-SVID** của chính nó (auth `jwt`, role `sts`: `bound_subject` = SPIFFE ID sts, aud `vault`, token 10 phút, chỉ policy [sts.hcl](../../vault/policies/sts.hcl)), gọi `transit/sign/sts-signing` (`marshaling_algorithm=jws`, `key_version` cố định cho cả `kid` và chữ ký). Khóa `ecdsa-p256`, `exportable=false`, `allow_plaintext_backup=false`, `deletion_allowed=false` — khóa riêng không rời Vault, pod sts không giữ khóa. `kid` = RFC 7638 thumbprint khóa công khai của phiên bản Transit; JWKS phục vụ ở `GET /jwks` (mTLS, PEP P8/P9) gồm mọi phiên bản còn hiệu lực (`x-vault-version`) → xoay khóa Transit không làm hỏng token đang sống.

### 5.4 Bên nhận (payment-svc) — [tokens.verify_delegation](../../services/trustkit/trustkit/tokens.py)

`alg` = ES256 (chặn `none`/HS*), `typ` = `nt2205-delegation+jwt` (token Keycloak bị loại ngay: AT-10), `kid` có trong JWKS sts (tải qua mTLS tới đúng ID sts, cache 60 s, tải lại khi gặp `kid` lạ ≥ 10 s/lần), chữ ký, `iss` = sts, `aud` là **chuỗi** và = chính mình, `exp − iat ≤ 120 s`, chưa hết hạn (leeway **5 s**), `act.sub` = caller đã xác thực và không có `act` lồng, `cnf.x5t#S256` = chứng chỉ của bên trình (mTLS: chứng chỉ peer; proxy: chứng chỉ ký RFC 9421) — so sánh hằng thời gian, `jti` chưa dùng (cache tới `exp` + 30 s). Sau đó PEP (P4/P5) với `token_kind=delegation`. Token không bao giờ được ghi log; log chỉ có `jti`, `kid`, `cnf`, claim không nhạy cảm.

## 6. Keycloak

Chi tiết ở [keycloak/README.md](../../keycloak/README.md). Tóm tắt: HTTPS-only 8443 (TLS 1.3, chứng chỉ `pki_int`), HTTP tắt, issuer cố định; khóa realm ECDSA P-256, access token ES256 sống 300 s; client public `shop-web` (Code + PKCE S256) và `shop-cli` (ROPC chỉ cho test); scope `orders:create`/`reports:read` thêm `aud` = SPIFFE ID service đích, `payments:*` không có `aud`; scope chỉ cấp khi user có vai trò (`customer`/`analyst`); thuộc tính `tenant` trong user profile (chỉ admin sửa). Mật khẩu 3 user demo sinh ngẫu nhiên lúc deploy (Secret `security/keycloak-users`), file realm chỉ có placeholder. Token thật (G4-T01): `alg ES256`, `aud = spiffe://…/order-svc`, `azp shop-cli`, `scope "openid orders:create payments:create"`, `tenant t-alpha`, TTL 300 s.

## 7. Kết quả kiểm thử

### 7.1 `make test`

[test-*.txt](evidence/): `opa test` **38/38** (OPA 1.19.0), `opa check --strict` ok, manifest khớp (sha256 `a50e4719…`), pytest trustkit **179 passed** (GĐ3 79 → +100: `test_pep` 30, `test_tokens` 41, `test_sts` 29 — gồm ca leeway 5 s thêm sau §8).

### 7.2 Trong cụm — 63/63 ca đạt

[summary-20261214T030525Z.txt](evidence/summary-20261214T030525Z.txt) (từng ca, mong đợi/thực tế, tóm tắt token không có chữ ký), thô ở [evidence/raw/](evidence/raw/) (`gd4.sh` từ chối lưu nếu thấy JWT). Lần chạy `authz` đầu tiên (trượt AT11-17, §8) giữ ở `raw/firstrun-leeway30-*`.

| Nhóm | Ca | Kết quả |
|---|---|---|
| Luồng dương (`gd4-verify`) | G4-01 direct, G4-02 proxy (qua gateway + Kourier), G4-03 bob/t-beta, G4-04 carol đọc báo cáo, G4-05 đọc đơn, G4-06 JWKS sts, 3 token Keycloak | 201/200, `policy_version` 1.0.0, rule P1/P7/P4 (+P6 đường proxy), TLS 1.3 `TLS_AES_256_GCM_SHA384` ở biên |
| **AT-08** authenticated-but-unauthorized | AT08-01 report-svc → `POST /payments`; 02 report-svc cầm token alice → order-svc; 03 gateway → payment-svc; 04 order-svc → report-svc; 05 report-svc → route `/payments`; 06 report-svc → JWKS sts | **403 `caller_not_permitted`, `policy_version` 1.0.0** (mTLS thành công, sự kiện `authn` allow ngay trước `authz` deny) |
| | AT08-07 bob (t-beta) đọc đơn alice (t-alpha) | 403 `tenant_mismatch` |
| | AT08-08 carol (không vai trò customer) xin `orders:create` | Keycloak không cấp scope/aud → 401 `user_token_audience_mismatch` |
| | AT08-09 alice không đồng ý `payments:create` | sts từ chối `scope_exceeds_subject` → order-svc 403, không gọi payment-svc |
| | AT08-10 không token ở biên | 401 `bearer_missing` |
| **AT-10** chuyển tiếp token Keycloak | AT10-01 mTLS, AT10-02 qua gateway (ký RFC 9421) | 401 `delegation_typ_invalid` |
| | AT10-03 không token ủy quyền | 403 `token_required` |
| **AT-11** leo quyền ở sts | 01 scope rộng hơn; 02 scope không ủy quyền được; 03/04 aud report-svc / sts; 05 sửa scope token gốc; 06 `alg none`; 07 report-svc đổi token (scope hợp lệ); 08 actor_token của order-svc trình từ report-svc; 09 token ủy quyền làm subject | 400 `scope_exceeds_subject`, `exchange_scope_not_delegable`, `exchange_target_not_allowed` ×2, `subject_token_signature_invalid`, `subject_token_alg_not_allowed`; **403 `caller_not_permitted`**; 400 `actor_mismatch`, `subject_token_kid_unknown` |
| **AT-11** dùng sai token ủy quyền | 10 dùng 2 lần; 11 report-svc trình token của order-svc; 12 sửa scope; 13 `alg none`; **14 pod khác mang SVID order-svc khác** (SVID mint bởi SPIRE, ns rogue); 15 đối chứng; 16 token `payments:read` để tạo; 17 sau 130 s | 201 rồi 401 `delegation_jti_replay`; 401 `delegation_actor_mismatch`, `delegation_signature_invalid`, `delegation_alg_not_allowed`, **`delegation_cnf_mismatch`**; 201; 403 `scope_insufficient`; 401 `delegation_expired` |
| **AT-09** fail-closed | AT09-00 đối chứng; OPA scale 0: 01 đặt hàng, 02 token ủy quyền hợp lệ cấp trước, 03 đổi token, 04 ca AT-08, 05 đọc đơn; 06 OPA chạy nhưng NetworkPolicy chặn; 07 sau khôi phục | 201; **403 `pdp_timeout`** (1 s) ×4, sts **503 `pdp_timeout`**; **403 `pdp_unavailable`**; 201 |

### 7.3 D4, D5

- [D4_authz.csv](../../evidence/D4_authz.csv): 55 quyết định (36 allow, 19 deny); `policy_version` có ở mọi dòng trừ 6 dòng PDP không trả lời (đúng: không có quyết định của policy nào). Độ trễ PDP (49 quyết định có trả lời, PEP → OPA qua TLS): trung vị 5,2 ms, p95 11,0 ms, max 12,4 ms.
- [D5_delegation.csv](../../evidence/D5_delegation.csv): 65 bước — `user_token` (order-svc/report-svc), `request` (order-svc gọi sts), `exchange` (sts: allow có `jti`, `kid`, `key_version`, `cnf_x5t`, `ttl_s`=120, `policy_version`; deny có lý do), `verify` (payment-svc: `presenter_x5t` so với `cnf_x5t`). Đổi token ở sts: trung vị 10,2 ms, max 52 ms (gồm xác minh 2 token, PDP, Vault Transit sign, tự xác minh).
- Mỗi dòng có `case_id` (ghép theo `trace_id`); `(nền: tải JWKS sts)` là payment-svc tải JWKS của sts (P8), không thuộc request nào.

### 7.4 Tái dựng chuỗi gọi (G4-01, trích [chain-20261214T030525Z.txt](evidence/chain-20261214T030525Z.txt), trace_id `0219d63e…`)

```text
03:02:16.424 order-svc   authn          allow  caller=gateway serial=89d3be72… authn=mtls
03:02:16.438 order-svc   token          allow  user=alice tenant=t-alpha scopes=openid orders:create payments:create
03:02:16.448 order-svc   authz          allow  caller=gateway serial=89d3be72… order-svc/orders:create subject=alice
                                               tenant=t-alpha token=user policy_version=1.0.0 rule=P1
03:02:16.461 sts         authn          allow  caller=order-svc serial=3673e8e9… authn=mtls
03:02:16.495 sts         authz          allow  caller=order-svc serial=3673e8e9… sts/token:exchange subject=alice
                                               policy_version=1.0.0 rule=P7
03:02:16.512 sts         delegation     allow  step=exchange sub=alice act=order-svc aud=payment-svc scope=payments:create
                                               jti=UTktKFFf… kid=c3ClDU3L… key_version=1 cnf=… ttl=120 policy_version=1.0.0
03:02:16.514 order-svc   token_exchange        → sts HTTP 200 granted=payments:create expires_in=120
03:02:16.532 payment-svc authn          allow  caller=order-svc serial=3673e8e9… authn=mtls+httpsig
03:02:16.548 payment-svc delegation     allow  step=verify caller=order-svc serial=3673e8e9… sub=alice act=order-svc
                                               jti=UTktKFFf… (= jti sts vừa cấp)
03:02:16.558 payment-svc authz          allow  caller=order-svc payment-svc/payments:create subject=alice actor=order-svc
                                               tenant=t-alpha token=delegation policy_version=1.0.0 rule=P4
03:02:16.558 payment-svc payment_created       payment_id=p-0a76a1b8… order_id=o-856e01fd… tenant=t-alpha actor=order-svc
03:02:16.560 order-svc   order_created         order_id=o-856e01fd… subject_username=alice route=direct payment_status=201
03:02:16.562 gateway     edge_request          POST /orders → order-svc HTTP 201
```

Chuỗi "ai (user `sub`) → qua ai (`act`, serial SVID mỗi chặng) → làm gì (resource/action) → được phép theo luật nào (`rule`, `policy_version`) → bằng token nào (`jti`, `kid`, `key_version`)" đọc được trực tiếp từ log; `jti` nối sự kiện cấp (sts) với sự kiện dùng (payment-svc).

## 8. Sai khác so với kế hoạch và lý do

| Kế hoạch / thiết kế | Thực tế | Lý do |
|---|---|---|
| GĐ3: `allowed_callers` ở listener (từ chối ở TLS) | Registry v3 bỏ `allowed_callers`; listener nhận mọi workload đã đăng ký (exact ID), quyền gọi do OPA | I5: một chỗ quyết định có version, có log lý do + `policy_version` (AT-08 đòi hỏi). Hệ quả: GĐ3 C-02, C-11 (report-svc → payment-svc/order-svc) và D-11 (report-svc ký request) nay bị từ chối ở PEP (`403 caller_not_permitted`) thay vì ở TLS (`spiffe_id_not_allowed`) — xem §8.1. Danh tính không đăng ký / sai trust domain / CA lạ vẫn bị chặn ở TLS như cũ |
| TTL token ủy quyền 2 phút | Lần chạy đầu AT11-17: token dùng được sau 125 s (201) | Kiểm `exp` dùng leeway chung 30 s → TTL thực 150 s. Sửa: leeway riêng 5 s cho token ủy quyền (sts và bên kiểm cùng cụm, NTP); thêm pytest; chạy lại: 401 `delegation_expired` ở 130 s. Token Keycloak giữ leeway 30 s |
| AT-09: OPA chết → `pdp_unavailable` | OPA 0 pod → `pdp_timeout`; NetworkPolicy chặn → `pdp_unavailable` | Service không endpoint: kube-proxy bỏ SYN (như GĐ3 §7) → hết 1 s; kube-router (NetworkPolicy của k3s) REJECT → bị từ chối ngay. Cả hai đều từ chối — điều kiện AT-09 là "deny với lý do PDP", không phụ thuộc kiểu lỗi |
| Keycloak: luồng người dùng chuẩn | Client `shop-cli` bật Resource Owner Password cho kiểm thử tự động | Test chạy không người trong cụm; `shop-web` (Code + PKCE) là client dành cho người. ROPC bị RFC 9700 khuyến nghị bỏ → §10 |
| Keycloak HTTP sau proxy (GĐ1) | HTTPS-only, `proxy.enabled=false`, hostname cố định | Token phải có `iss` ổn định và kênh lấy JWKS phải xác thực được (Root nt2205) |
| OPA HTTP (GĐ1, chứng chỉ tự sinh của chart) | Chứng chỉ `pki_int`, client kiểm hostname | PEP cần biết chắc đang nói với PDP thật (`pdp_tls_untrusted` nếu không) |
| Image `nt2205-sts` từ GHCR | Nạp thẳng containerd wk-02 cùng digest GHCR (`e3a24a…`, sau đó `ece113…`) | Package GHCR mới tạo mặc định private → kubelet pull ẩn danh 401 (4 package cũ public). §9 |
| Probe sts (GĐ2) | Thay bằng service thật ([services/k8s/gd4.yaml](../../services/k8s/gd4.yaml)); `deploy.sh probes` không còn áp gì | sts là service thật cùng SA/CSI, giữ `/svid` cho `gd2-verify` |

### 8.1 Chạy lại GĐ3 sau GĐ4

`make gd3-verify` + `make gd3-tests` trên image GĐ4 ([evidence/gd3-regression/](evidence/gd3-regression/); bảng
[D3_authentication-after-gd4.csv](evidence/gd3-regression/D3_authentication-after-gd4.csv); `evidence/D3_authentication.csv` giữ bản GĐ3):
**27/27 ca tấn công vẫn bị từ chối.** 24/31 ca giữ nguyên quyết định và mã lý do. 7 ca khác mã, đúng như thiết kế:

| Ca GĐ3 | GĐ3 | Sau GĐ4 | Giải thích |
|---|---|---|---|
| C-02, C-11 (report-svc → payment-svc / order-svc, SVID hợp lệ) | TLS `spiffe_id_not_allowed` | `authn` allow → **PEP 403 `caller_not_permitted`**, `policy_version` 1.0.0 | Chính là AT-08: quyền gọi chuyển sang OPA |
| D-11 (report-svc ký bằng SVID của mình + JWT-SVID không khớp) | `spiffe_id_not_allowed` | 401 `jwt_sub_mismatch` | Vẫn bị chặn ở xác thực; trước đây kiểm danh sách gọi chạy trước kiểm `sub` |
| C-01, D-01 (luồng đặt hàng không token người dùng) | 201 | 403 `token_required` ở order-svc | GĐ4 bắt buộc token Keycloak — luồng dương mới là G4-01/02 |
| C-07, D-02 (đối chứng: request hợp lệ về xác thực, không token ủy quyền) | 201 | `authn` allow → 403 `token_required` ở payment-svc | Đối chứng vẫn chứng minh lớp xác thực chấp nhận; lớp phân quyền đòi token ủy quyền |

Bộ test GĐ3 giữ nguyên (không chèn token) để thấy rõ tác động của GĐ4; luồng có token kiểm ở `make gd4-verify`.

## 9. Việc cần làm tay

1. **Package GHCR `nt2205-sts`**: chuyển sang public (như 4 package kia; image không chứa secret) hoặc tạo `imagePullSecret` chỉ `read:packages` cho ns `security`. Đến lúc đó `make images` cần nạp image sts vào containerd wk-02 (lệnh trong §8, đã làm 2 lần trong GĐ4).
2. Sau `make rebuild`: `make gd4-platform` (Vault setup + chứng chỉ + OPA + Keycloak) trước `make gd4-deploy`.

## 10. Rủi ro và giới hạn còn lại

- **Endpoint quyết định của OPA gọi được từ mọi pod** (`POST /` không cần token): kẻ trong cụm hỏi được "X có được làm Y không". Không lộ bí mật, không đổi được policy (`/v1/*` cần token). Giảm thiểu: NetworkPolicy chỉ cho ns `shop`, `edge`, `security` (GĐ6).
- **Cache `jti` và nonce RFC 9421 nằm trong RAM từng replica**: payment-svc `max-scale: 3` → token ủy quyền phát lại được tối đa một lần ở mỗi replica khác trong 120 s, **nhưng chỉ bởi chính pod order-svc giữ khóa** (cnf + mTLS/chữ ký). GĐ5: idempotency `order_id` trong PostgreSQL.
- **sts một replica, phụ thuộc Vault và OPA**: Vault sealed hoặc OPA lỗi → không phát token (fail-closed, mất khả dụng chứ không mất an toàn). Token Vault của sts sống 10 phút trong RAM; log ghi `accessor` (không dùng để đăng nhập).
- **Khóa riêng TLS của OPA nằm trong Secret release Helm** (`--set-file key`): ai đọc được Secret ns `security` đọc được khóa. Đã giới hạn RBAC ở GĐ1; GĐ6 cân nhắc mount Secret `opa-tls` trực tiếp.
- **ROPC (`shop-cli`)**: mật khẩu user đi qua client. Chỉ dùng trong lab cho test; triển khai thật tắt `directAccessGrantsEnabled`.
- **Token Keycloak 5 phút, không kiểm thu hồi** (không introspection): user bị khóa vẫn đặt hàng được tới khi token hết hạn; token ủy quyền 2 phút giới hạn thêm phạm vi.
- Ma trận quyền hiện chưa phân biệt số tiền/giới hạn nghiệp vụ (ABAC theo `amount`) — ngoài phạm vi đề tài.

## 11. Đầu vào cho GĐ5

- payment-svc có sẵn `subject`, `actor`, `tenant`, `jti`, `policy_version` trong bản ghi thanh toán → cột AAD/metadata cho mã hóa envelope (Transit `payments-kek`) và chuỗi audit.
- `vault/setup.sh` + JWT auth (JWT-SVID) dùng lại cho payment-svc (role mới, `bound_subject` = payment-svc, policy chỉ `transit/encrypt|decrypt/payments-kek`).
- Thay cache `jti` RAM bằng ràng buộc duy nhất trong PostgreSQL (§10).
