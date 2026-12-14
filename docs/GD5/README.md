# GĐ5 — Khóa, secret và audit: báo cáo hoàn thành

Ngày thực hiện: 14/12/2026. Trạng thái: **hoàn thành**. Track H (Vault JWT-SVID, envelope encryption, credential DB động, xoay KEK, audit có chuỗi băm).

## 1. Sản phẩm đầu ra

| Sản phẩm (theo kế hoạch) | Vị trí | Trạng thái |
|---|---|---|
| Cấu hình Vault bằng script vault CLI, idempotent | [vault/setup.sh](../../vault/setup.sh), [vault/policies/](../../vault/policies/), `vault.sh setup` | ✅ chạy qua root token tạm (generate-root, thu hồi ngay sau khi chạy) |
| **JWT auth bằng JWT-SVID**: role theo service, `bound_subject` = SPIFFE ID | `auth/jwt` trong setup.sh | ✅ 5 role, aud `vault`, token 10 phút, không có policy `default`; AT12-05/13/14/15 |
| **Envelope encryption AES-256-GCM**, KEK trong Transit, AAD = tenant + payment_id, chỉ lưu wDEK | [trustkit/envelope.py](../../services/trustkit/trustkit/envelope.py), [payment-svc](../../services/payment-svc/app.py), [shop.sql](../../platform/postgres/shop.sql) | ✅ `payments-kek` (aes256-gcm96, **derived**, không export được) |
| **Credential DB động**, lease 15 phút, quyền tối thiểu theo service | [trustkit/db.py](../../services/trustkit/trustkit/db.py), `database/roles/*` | ✅ user `v-<svc>-…` có `VALID UNTIL`, thuộc nhóm `payment_rw`/`order_rw`/`report_ro` |
| **Xoay KEK** + rewrap, là target Makefile | `make rotate-kek` ([scripts/gd5.sh](../../scripts/gd5.sh)), `vault.sh rotate-kek [retire]` | ✅ rotate → Job rewrap → retire phiên bản cũ; ciphertext dữ liệu không đổi |
| **Log có chuỗi băm** đẩy về Loki (spiffe_id, svid_serial, policy_version, key_version, trace_id) | [trustkit/audit.py](../../services/trustkit/trustkit/audit.py), [events.py](../../services/trustkit/trustkit/events.py), [anchor.py](../../services/trustkit/trustkit/anchor.py), [alloy-values.yaml](../../platform/observability/alloy-values.yaml) | ✅ SHA-256 trên JCS (RFC 8785), điểm neo Ed25519 ký bằng Transit; audit device của Vault cũng về Loki |
| **Không còn secret tĩnh** | `make gd5-secrets` | ✅ gitleaks 0/0/0 (cây làm việc, lịch sử git, image), 5 service không dùng Secret K8s nào cho credential |
| **report-svc không dùng được KEK** | `make gd5-tests` (AT-12) | ✅ encrypt/decrypt/rewrap/đọc khóa đều 403, kèm bản ghi Vault audit |
| **Dashboard Grafana** | [nt2205-gd5.json](../../platform/observability/dashboards/nt2205-gd5.json) (sinh bởi [dashboard.py](../../scripts/gd5/dashboard.py)) | ✅ provisioning từ ConfigMap, 19/19 truy vấn có dữ liệu qua Grafana API |
| Log D6 (dùng khóa / credential) | [evidence/D6_key_use.csv](../../evidence/D6_key_use.csv) | ✅ 289 dòng, từ hai phía: sự kiện ứng dụng và audit device của Vault |

Điều kiện hoàn thành trong kế hoạch: *report-svc không wrap/unwrap được bằng payments-kek và grep repo/image không còn secret tĩnh.* Đạt: AT12-01…04 (report-svc) trả 403 `permission denied` và Vault ghi lại từng request bị từ chối. AT-14: gitleaks không phát hiện gì trên repo, lịch sử git và `/app` của image. Ca đối chứng dương (file kiểu P0 với khóa ngẫu nhiên) vẫn bị phát hiện, chứng tỏ allowlist không che secret thật. Tổng cộng **92/92** ca trong cụm và **225/225** pytest đạt (§8).

## 2. Kiến trúc khóa và secret

```text
                      SPIRE (nt2205.lab) ── JWT-SVID (aud=vault, ES256, 5 phút) ──┐
                                                                                  ▼
 payment-svc ──auth/jwt/login role=payment-svc (bound_subject = SPIFFE ID)──▶ Vault 2.2.2  (token 10 phút,
   │                                                                          │      policy payment-svc)
   │  seal(): DEK = 32 byte ngẫu nhiên (trong RAM), nonce 12 byte              │
   │          ct = AES-256-GCM(DEK, nonce, {amount,currency,user,subject}, AAD = ctx)
   │          wDEK = transit/encrypt/payments-kek(DEK, context = ctx)  ───────▶│ payments-kek (aes256-gcm96,
   │          ctx = "nt2205/payments/v1|<tenant>|<payment_id>"                 │   derived: HKDF theo context,
   │                                                                          │   exportable=false)
   │  INSERT shop.payments(payment_id, tenant, nonce, ct, wdek, kek_version)  │
   │  ── user PostgreSQL động ◀── database/creds/payment-svc (15 phút) ───────│ database/ (plugin postgresql,
   ▼                                                                          │   vault_admin, verify-full)
 PostgreSQL 18 (CNPG, TLS chứng chỉ pki_int) — CHỈ có ciphertext + wDEK        │ transit/sign/audit-anchor-<svc>
                                                                              │   (Ed25519, khóa riêng từng service)
 mọi service: log JSON → chuỗi băm (boot_id, seq, prev_hash, hash) → stdout → Alloy → Loki ◀── audit device Vault
```

| Secret / khóa | Trước (P0) | Sau (GĐ5) |
|---|---|---|
| Xác thực service → service | `API_KEY` tĩnh dùng chung (Secret `p0-env`) | X.509-SVID 1 giờ (GĐ2–3), không có secret tĩnh |
| Credential DB | `DATABASE_URL` tĩnh, user `p0_app` (owner) | user động 15 phút, mỗi service một nhóm quyền, Vault DROP khi hết lease |
| Xác thực tới Vault | — | JWT-SVID 5 phút. Không cần secret khởi đầu (secret-zero) vì danh tính do SPIRE attest |
| Dữ liệu thanh toán ở DB | rõ | AES-256-GCM, khóa riêng từng bản ghi, KEK không rời Vault |
| Mật khẩu `vault_admin` (bootstrap) | — | PostgreSQL chỉ nhận SCRAM verifier. Vault nhận mật khẩu qua stdin rồi `rotate-root` ngay, nên không ai còn biết mật khẩu |

## 3. Vault

### 3.1 JWT auth bằng JWT-SVID
`auth/jwt/config`: `jwks_url` = OIDC Discovery Provider của SPIRE (TLS, tin Root offline), `bound_issuer` = `https://oidc-discovery.nt2205.lab`, `jwt_supported_algs=ES256`. Có 5 role (`order-svc`, `payment-svc`, `report-svc`, `sts`, `gateway`). Mỗi role có `bound_subject` = SPIFFE ID, `bound_audiences=vault`, `token_ttl=token_max_ttl=10m`, `token_no_default_policy=true`, và chỉ một policy trùng tên service. [trustkit/vault.py](../../services/trustkit/trustkit/vault.py) xin JWT-SVID mới từ Workload API mỗi lần đăng nhập. Khi gặp 403 vì token hết hạn, client đăng nhập lại một lần. Khi tắt, client gọi `auth/token/revoke-self`, Vault thu hồi luôn các lease DB con.

Audit: mount `jwt/` được tune `audit_non_hmac_request_keys=role` và `audit_non_hmac_response_keys=error`. Nhờ vậy Vault audit ghi rõ role nào bị từ chối và vì sao, còn JWT vẫn bị HMAC.

### 3.2 Policy (least privilege)

| Service | Transit | Database | Khác |
|---|---|---|---|
| payment-svc | `encrypt`, `decrypt`, `rewrap` trên `payments-kek`; đọc metadata khóa; `sign/audit-anchor-payment-svc` | `creds/payment-svc` | `revoke-self` |
| order-svc | `sign/audit-anchor-order-svc` | `creds/order-svc` | `revoke-self` |
| report-svc | `sign/audit-anchor-report-svc` | `creds/report-svc` | `revoke-self` |
| sts | `sign/sts-signing` (GĐ4), `sign/audit-anchor-sts` | — | `revoke-self` |
| gateway | `sign/audit-anchor-gateway` | — | `revoke-self` |

Không service nào có quyền `rotate`, `config`, `export`, `backup` hay xóa khóa. Các việc đó do quản trị làm qua `vault.sh` với root token tạm.

### 3.3 Khóa dẫn xuất (`derived=true`) thay cho `associated_data` — quyết định thiết kế
Kế hoạch ghi "AAD = payment_id + tenant". AAD được dùng nguyên văn cho lớp AES-GCM ở ứng dụng. Riêng phía Transit, thử trên Vault 2.2.2 cho thấy `associated_data` dùng được cho encrypt/decrypt, nhưng **`transit/rewrap` (đơn lẻ và batch) không nhận AD** và trả `cipher: message authentication failed`. Như vậy không xoay KEK được nếu bọc bằng AD. Vì vậy `payments-kek` là khóa **derived**: Transit dẫn xuất khóa con bằng HKDF-SHA256 theo `context`, và `context` = chính chuỗi AAD. Kết quả là wDEK gắn mật mã với bản ghi giống như AD (unwrap sai context → 400, AT12-17, AT12b-31/42), đồng thời `rewrap` vẫn chạy được (ROT-14).

### 3.4 Database secrets engine
`database/config/shop-pg`: plugin postgresql, `sslmode=verify-full` + `tls_ca` (Root offline), user `vault_admin`. User này có CREATEROLE, ADMIN trên ba nhóm quyền và `pg_signal_backend`, nhưng không phải superuser. Ngoài ra: `password_policy=nt2205-db` (32 ký tự), `username_template=v-<role>-<random8>-<unix>`, `verify_connection=true`, rồi `rotate-root`. Mỗi role có `default_ttl=15m`, `max_ttl=1h`:
- creation: `CREATE ROLE "{{name}}" LOGIN PASSWORD … VALID UNTIL '{{expiration}}' IN ROLE <nhóm>`. `VALID UNTIL` là chốt chặn phía PostgreSQL nếu Vault không kịp thu hồi.
- revocation: `pg_terminate_backend` các phiên của user rồi `DROP ROLE`. Đã kiểm chứng: thu hồi lease thì phiên đang mở bị cắt (`AdminShutdown`).

Server PostgreSQL dùng chứng chỉ do `pki_int` cấp (`vault.sh tls-svc postgres` → Secret `data/pg-server-tls`, CNPG nạp nóng), nên client kiểm được `verify-full` bằng trust bundle SPIFFE.

## 4. Envelope encryption (M11)
- `Envelope.seal()`: DEK 32 byte (`secrets.token_bytes`), nonce 96 bit ngẫu nhiên. Mỗi bản ghi có DEK riêng nên giới hạn nonce của GCM không thành vấn đề. Payload `{amount, currency, user, subject}` được mã hóa với AAD = `nt2205/payments/v1|tenant|payment_id`. DEK được bọc bằng `transit/encrypt/payments-kek` (context = AAD) rồi bị xóa khỏi biến. DB chỉ lưu `alg=A256GCM`, `aad_version=v1`, `nonce`, `ct‖tag`, `wdek` (`vault:vN:…`) và `kek_version`.
- `open()`: unwrap bằng context tính lại từ cột `tenant`, `payment_id` của bản ghi, rồi AES-GCM verify. Mọi lỗi đều trả lý do ổn định: `dek_aead_auth_failed` (ct/nonce bị sửa hoặc hoán đổi), `vault_cipher_auth_failed` (wDEK của bản ghi khác hoặc tenant bị đổi), `vault_key_version_disallowed` (wDEK của phiên bản KEK đã retire), `vault_permission_denied`.
- Mỗi lần wrap/unwrap/rewrap phát sự kiện `key_use` (key_name, op, key_version, payment_id, tenant, decision, reason, ms, trace_id). Độ trễ đo được: wrap trung vị 4,1 ms (tối đa 9,0), unwrap 3,0 ms (tối đa 8,8).
- order-svc **chỉ lưu tham chiếu** thanh toán (`payment_id`, `kek_version`) trong `shop.orders`. Lỗi tìm ra khi làm GĐ5: bản đầu chép nguyên phản hồi của payment-svc (amount/user/subject) vào `doc` dạng rõ. Đã sửa ở `stored_doc()` và di trú 44 đơn cũ bằng câu UPDATE idempotent trong shop.sql. Ca G5-08 kiểm: `orders_with_payment_body = 0`.

## 5. Credential DB động
[trustkit/db.py](../../services/trustkit/trustkit/db.py) (psycopg 3, pool nhỏ theo "thế hệ" credential). CA bundle được ghi vào memfd (`/proc/self/fd/N`), không ra đĩa. Mật khẩu chỉ nằm trong RAM.
- Lease thực tế: Vault cấp lease 900 s, nhưng lease là con của token Vault (10 phút), nên thời gian sống hiệu dụng = min(lease, phần còn lại của token). Service xin credential mới ở **2/3** thời gian đó (sự kiện `db_credential` có `lease_ttl_s=900`, `effective_ttl_s`, `vault_token_ttl_left_s`, `generation`, `previous_username`).
- Lỗi kết nối hoặc xác thực (user bị thu hồi) → `db_error` → xin credential mới và thử lại một lần (`reason=after_db_error`, có `previous_username`). Không cần khởi động lại pod (DB-04).
- Quyền theo nhóm ([shop.sql](../../platform/postgres/shop.sql)): `payment_rw` được SELECT, INSERT `shop.payments` và chỉ UPDATE các cột `wdek`, `kek_version`, `rewrapped_at`. `order_rw` được SELECT, INSERT `shop.orders`. `report_ro` chỉ SELECT hai view `security_barrier` (`payments_daily`, `orders_daily`). Không nhóm nào có DELETE hoặc DDL (AT12-20…24).

## 6. Xoay KEK — `make rotate-kek`

1. **Trước:** đếm số bản ghi theo `kek_version` và lưu `sha256(ct)`, `md5(wdek)` của từng bản ghi (ROT-01…03).
2. `vault write -f transit/keys/payments-kek/rotate` (ROT-10). Từ đây mọi lần wrap dùng phiên bản mới, còn bản cũ vẫn giải được (ROT-12, ROT-13).
3. **Job rewrap** dùng cùng image (digest), SA và nhãn với payment-svc, nên có cùng SVID, role Vault và nhóm DB. Job chạy `python /app/app.py rewrap`: chọn các bản ghi có `kek_version < latest`, gọi `transit/rewrap` theo batch với context của từng bản ghi, rồi `UPDATE … WHERE wdek = <cũ>` (khóa lạc quan). DEK không bao giờ rời Transit (ROT-14). Service `payment-svc-mtls` chọn pod theo nhãn Knative, nên pod Job không lọt vào endpoint.
4. **Sau:** 68/68 bản ghi lên v6, `sha256(ct)` không đổi 68/68, wDEK đổi 68/68 (ROT-15). Bản ghi cũ đọc lại đúng nội dung (ROT-16).
5. `vault.sh rotate-kek retire` đặt `min_decryption_version = min_encryption_version = latest` (ROT-20). wDEK của bản sao lưu trước khi xoay không còn giải được, kể cả bởi payment-svc (ROT-22: `ciphertext or signature version is disallowed by policy (too old)`). Phục hồi DB từ backup cũ thì bản ghi đó không đọc được (ROT-26: `vault_key_version_disallowed`). Đây là cách "crypto-shred" phiên bản cũ.

Trong ngày, KEK đã xoay v1 → v6 qua các lần chạy thử. Lần chạy làm bằng chứng là v5 → v6.

## 7. Audit có chuỗi băm (M12)

### 7.1 Chuỗi
Mọi dòng log của `trustkit.events` (5 service và Job) được niêm phong trước khi in. Mỗi dòng mang `spiffe_id`, `svid_serial` (lấy từ SVID đang dùng, không ghi đè được bằng tham số), `boot_id` (ngẫu nhiên mỗi lần khởi động), `seq`, `prev_hash` và `hash` = SHA-256(`prev_hash` ‖ JCS(bản ghi trừ `hash`)). JCS là RFC 8785, gồm cả quy tắc số ES6 và sắp khóa theo UTF-16. Genesis `h_0 = SHA-256("nt2205-audit-v1" ‖ spiffe_id ‖ boot_id)`. Sự kiện quyết định mang thêm `policy_version` (authz), `key_version` (key_use), `trace_id`.

### 7.2 Điểm neo
Cứ 100 bản ghi, hoặc 60 s nếu có bản ghi mới, và một lần khi tắt, service ký `JCS({v, spiffe_id, boot_id, seq, hash, ts})` bằng `transit/sign/audit-anchor-<service>` (Ed25519). Kết quả là sự kiện `audit_anchor` nằm ngay trong chuỗi. Vault lỗi hay đang sealed thì service vẫn chạy (`audit_anchor_error`); lần neo sau sẽ phủ các bản ghi còn lại. Thời gian ký trung vị 10,2 ms.

### 7.3 Loki
Alloy gửi nguyên văn dòng log (chuỗi băm tính trên nội dung) và gắn thêm nhãn `audit="anchor"` cho điểm neo, `audit="vault"` cho audit device của Vault (stdout, giá trị nhạy cảm đã HMAC).

### 7.4 Kiểm chứng ([audit_check.py](../../scripts/gd5/audit_check.py), `make gd5-audit`)
Log được tải từ Loki ([loki_dump.py](../../scripts/gd5/loki_dump.py), qua API server proxy), khóa công khai lấy bằng `vault.sh anchor-keys` ([audit-anchor-keys.json](evidence/audit-anchor-keys.json)), rồi chạy `trustkit.audit.verify_chain`. Kết quả trên cửa sổ 04:13–07:33 ([audit-20261214T073255Z.txt](evidence/audit-20261214T073255Z.txt)):
- 2 865 dòng, 2 713 bản ghi có chuỗi, **36/36 chuỗi hợp lệ**, **180/180 điểm neo có chữ ký Ed25519 hợp lệ**. Độ trễ lớn nhất từ lúc ghi tới lúc được neo là 60,1 s.
- **Thử sửa trên bản sao** (chuỗi order-svc). Sửa một bản ghi → `hash_mismatch`. Sửa rồi tính lại hash của chính bản ghi → `prev_hash_mismatch`. Tính lại toàn bộ phần sau → `anchor_hash_mismatch`. Sửa luôn `anchor_hash` → `anchor_signature_invalid`. Xóa → `seq_gap`. Xóa rồi đánh lại seq → `anchor_hash_mismatch`. Chèn → `seq_duplicate`. Đổi chỗ → `hash_mismatch`. **Cắt đuôi** kèm điểm neo: phần còn lại vẫn là một chuỗi hợp lệ, nên chỉ phát hiện được bằng **đối chiếu với Vault audit**, vì mỗi lần ký `transit/sign/audit-anchor-*` phải khớp với một điểm neo trong log (`vault_sign_without_app_anchor`). Kết quả: 9/9 trường hợp bị phát hiện.
- Đối chiếu trên dữ liệu thật: 181 lần ký thành công ở Vault, 180 khớp điểm neo. **Lần ký 04:20:53 của payment-svc không có điểm neo trong log.** Đây là khoảng 04:16–04:32: Alloy nạp cấu hình GĐ5 lỗi (`stage.match` không nhận backtick) và ngừng gửi log. Pod payment-svc tắt trong khoảng đó nên log của nó không bao giờ tới Loki. Cơ chế đối chiếu đã phát hiện đúng một khoảng mất log có thật. Đã sửa cấu hình, và [deploy.sh](../../platform/deploy.sh) nay gắn checksum cấu hình vào pod Alloy để không còn phụ thuộc vào hot-reload.

## 8. Kết quả kiểm thử

### 8.1 `make test` / `gd5.sh test` — [test-20261214T072516Z.txt](evidence/test-20261214T072516Z.txt)
**225/225** pytest trong image Linux: 179 ca cũ và 46 ca mới (`test_audit.py`: vector JCS, sửa/xóa/chèn/đổi chỗ, điểm neo giả; `test_envelope.py`: Transit giả có HKDF theo context, sai context, hoán đổi, xoay + rewrap + min_decryption_version; `test_db.py`: verify-full, refresh, lease bị thu hồi, không log mật khẩu).

Trong lúc làm đã sửa một test cũ chạy lúc đạt lúc không (`test_tls.py::test_no_client_certificate`). Nguyên nhân: client thấy handshake lỗi trước khi luồng server kịp ghi sự kiện. Helper `_deny()` nay chờ tối đa 2 s.

### 8.2 Trong cụm — 92/92 ca đạt ([summary-20261214T073551Z.txt](evidence/summary-20261214T073551Z.txt))

| Nhóm | Lệnh | Kết quả | Nội dung |
|---|---|---|---|
| Luồng dương | `make gd5-verify` | 12/12 | tạo đơn (direct, proxy, hai tenant), đọc lại thanh toán (unwrap + GCM), report qua view, đọc đơn từ DB. Superuser DB chỉ thấy ciphertext (`plaintext_hits=0`), đơn chỉ giữ tham chiếu thanh toán |
| AT-12 | `make gd5-tests` | 24/24 | xem §8.3 |
| AT-12b | `make gd5-tamper` | 22/22 | superuser lật bit ct → `dek_aead_auth_failed`. Hoán đổi (nonce, ct) giữa hai bản ghi → `dek_aead_auth_failed`. Chép wDEK của bản ghi khác → `vault_cipher_auth_failed`. Chuyển bản ghi sang tenant khác → alice bị PEP chặn (`tenant_mismatch`), bob (tenant mới) cũng không giải được (`vault_cipher_auth_failed`). Khôi phục xong thì đọc lại được |
| DB động | `make gd5-dbcreds` | 10/10 | user động có `VALID UNTIL`, không superuser/createrole. `vault lease revoke -prefix database/creds/payment-svc` → user bị DROP, phiên bị cắt; thanh toán kế tiếp vẫn 201 với user mới. Không còn user quá hạn chưa xóa |
| Xoay KEK | `make rotate-kek` | 24/24 | §6 |

### 8.3 AT-12 — chỉ payment-svc dùng được `payments-kek`

| Ca | Ai | Thao tác | Kết quả |
|---|---|---|---|
| AT12-01…04 | report-svc (đăng nhập hợp lệ bằng SVID của chính nó) | decrypt wDEK thật (context đúng), encrypt, rewrap, đọc metadata khóa | 403 `permission denied` |
| AT12-05 | report-svc | đăng nhập role `payment-svc` bằng JWT-SVID của chính nó | 400 `invalid subject (sub) claim` |
| AT12-06, 07 | report-svc | `database/creds/payment-svc`; ký điểm neo thay payment-svc | 403 |
| AT12-08 / 09 | report-svc (user DB động) | `SELECT shop.payments` / view tổng hợp | 42501 / 200 |
| AT12-10…12 | order-svc, sts, gateway | decrypt wDEK | 403 |
| AT12-13, 14 | report-svc, pod `rogue` không SVID | JWT ES256 tự ký mạo danh `sub = payment-svc` | 400 `failed to verify id token signature` |
| AT12-15 | payment-svc | JWT-SVID thật nhưng `aud = sts` | 400 `invalid audience` |
| AT12-16 / 17 | payment-svc | decrypt đúng context / context tenant khác | 200 (32 byte) / 400 `message authentication failed` |
| AT12-19 | payment-svc | `database/creds/report-svc` | 403 |
| AT12-20…24 | payment-svc, order-svc (user DB động) | DELETE, UPDATE tenant, đọc bảng của service khác, DDL | 42501 |

Mọi request bị từ chối đều có trong Vault audit (role đăng nhập, đường dẫn, lỗi), được tổng hợp trong D6 và trên dashboard (bảng "Vault: request bị từ chối theo role / đường dẫn").

### 8.4 AT-14 — secret tĩnh ([secrets-20261214T073325Z.txt](evidence/secrets-20261214T073325Z.txt))
- gitleaks v8.28.0 với `--redact` (báo cáo không chứa giá trị). Cây làm việc (file theo dõi + chưa bị ignore): **0**. Lịch sử git: **0**. `/app` của 5 image: **0**. Đối chứng dương: **1** (bắt được file kiểu P0).
- [.gitleaks.toml](../../.gitleaks.toml) = luật mặc định + allowlist **theo dòng** cho hai dương tính giả đã xem xét: cụm "authenticated-but-unauthorized" trong README và "gitleaks/trufflehog" trong traceability.csv.
- `Config.Env` của image chỉ có `GPG_KEY` của image gốc python. Đây là fingerprint khóa công khai ký bản phát hành CPython, không phải secret.
- Kiểm kê pod: 5 service GĐ5 **không có** biến môi trường lấy từ Secret và không mount Secret nào. Ngoại lệ là gateway mount `gateway-edge-tls`: chứng chỉ TLS biên do pki_int cấp (90 ngày) cho client ngoài mesh, không phải credential ứng dụng. Baseline P0: cả 3 pod `envFrom: p0-env` (`API_KEY`, `DATABASE_URL`).

| | P0 | GĐ5 |
|---|---|---|
| Secret tĩnh trong pod ứng dụng | 2 (dùng chung cho 3 pod) | 0 |
| Lộ một pod thì mất gì | API key của **mọi** service và quyền owner DB **vĩnh viễn** (tới khi đổi tay) | SVID 1 giờ của **một** service, token Vault ≤ 10 phút, user DB ≤ 15 phút **chỉ trong nhóm quyền của service đó** |
| Lộ bản dump DB | mọi thanh toán ở dạng rõ | ciphertext + wDEK, vô dụng nếu không có quyền `decrypt` trên Transit |
| Lộ log | — | log không chứa DEK/token/mật khẩu; sửa log thì bị phát hiện (§7.4) |

### 8.5 CHK-EBS (TR-20) — [disk-20261214T073519Z.jsonl](evidence/disk-20261214T073519Z.jsonl), `make gd5-disk`
Quét đĩa của cả 3 node (bỏ qua tmpfs như volume Secret của pod, và lớp image). Không có khóa riêng nào trùng khóa công khai của **Root CA offline, Intermediate pki_int, CA X.509 của SPIRE**. Không có file unseal key, root token hay token Vault. Dữ liệu Vault không chứa PEM ở dạng rõ. Datastore SPIRE không chứa khóa riêng (KeyManager `memory`). Vault (seal Shamir) có `core/hsm/_barrier-unseal-keys`: đây là keyring barrier đã được mã hóa bằng khóa ghép từ các mảnh Shamir, và các mảnh nằm ngoài cụm. Khóa riêng tìm thấy gồm: khóa CA và cert của chính k3s trên cp-01 (25), khóa host SSH, và khóa TLS trong `emptyDir` của pod (webhook spire-controller-manager, metrics, CNPG `server.key`). Ổ EBS đều `encrypted=true` (infra/main.tf), Secret K8s được mã hóa at-rest (`secrets-encryption: true`).

### 8.6 Dashboard ([dashboard-20261214T073125Z.jsonl](evidence/dashboard-20261214T073125Z.jsonl), `make gd5-dashboard`)
"NT2205 — Khóa, secret và audit (GĐ5)" (uid `nt2205-gd5`, thư mục NT2205, provisioned). Dashboard có 4 hàng, 19 panel:
- **Tổng quan:** PEP từ chối, Vault 403, số lần dùng KEK, credential DB đã cấp, điểm neo đã ký, lỗi điểm neo.
- **Phân quyền:** quyết định theo thời gian, từ chối theo SPIFFE ID bên gọi / lý do / `policy_version`, log từ chối gần nhất.
- **Khóa:** dùng KEK theo thao tác / phiên bản, Vault 403 theo role / đường dẫn, request theo role, log xoay KEK, user PostgreSQL động, lỗi DB.
- **Audit:** điểm neo mới nhất theo service, số bản ghi audit mỗi phút, luồng `audit=anchor`.

`dash_check.py` chạy mọi truy vấn **qua chính Grafana** (`/api/ds/query`, mật khẩu admin đọc từ Secret ngay trong tiến trình): **19/19 có dữ liệu**. Dashboard nằm trong repo, được nạp từ ConfigMap và không sửa được trên UI. Để xem: `kubectl -n observability port-forward svc/grafana 3000:80`.

### 8.7 D6 — [evidence/D6_key_use.csv](../../evidence/D6_key_use.csv)
289 dòng. `source=app` gồm `key_use` (wrap 13, unwrap 9 cho phép và 5 từ chối, rewrap 68), `db_credential`, `db_error`, `vault_login`, `audit_anchor`, `kek_rewrap_*`. Mỗi dòng có spiffe_id, svid_serial, key_version, policy_version, trace_id và vị trí trong chuỗi băm (`audit_boot_id`, `audit_seq`, `audit_hash`). `source=vault` là audit device: role, đường dẫn, kết quả; 19 request bị từ chối (12 cặp role × đường dẫn). `case_id` được gán theo `trace_id`, hoặc theo cửa sổ thời gian của ca.

## 9. Sai khác so với kế hoạch và lý do

| Kế hoạch | Thực hiện | Lý do |
|---|---|---|
| AAD gửi cho Transit (`associated_data`) | Khóa **derived**, `context` = AAD | Vault 2.2.2 không rewrap được ciphertext có AD (§3.3); derived key cho cùng ràng buộc theo bản ghi |
| Một khóa `audit-anchor` | Mỗi service một khóa `audit-anchor-<svc>` | Tách khóa (CR-10): service này không ký điểm neo thay service khác (AT12-07) |
| Lease DB 15 phút | Lease 15 phút; thời gian sống hiệu dụng ≤ token Vault 10 phút | Lease là con của token. Service xin lại ở 2/3 thời gian hiệu dụng |
| Rewrap trong service | Job Kubernetes dùng cùng danh tính payment-svc | Rewrap theo batch, chạy một lần sau rotate, có log và chuỗi audit riêng, không ảnh hưởng request |
| TR-16 / AT-14 ở GĐ6 | Làm ở GĐ5 | "Không còn secret tĩnh" là sản phẩm của GĐ5 |

Các lỗi tìm và sửa trong GĐ5 (ngoài code mới):
- Alloy: `stage.match` không nhận backtick, nên cả đường log bị đứt (§7.4).
- order-svc chép dữ liệu thanh toán ra ngoài envelope (§4).
- Sau khi chuyển từ "containerd import" sang GHCR, tham chiếu cũ cùng nội dung làm kubelet báo imageID cũ, nên selector image của payment-svc không khớp và pod không có SVID. [gd3.sh](../../scripts/gd3.sh) `images` nay tự xóa các tham chiếu `nt2205-*@sha256` không còn được ghim.

## 10. Việc cần làm tay
Không có. Image đã push lên GHCR được (thay cho việc nạp thẳng vào containerd ở GĐ4).

## 11. Rủi ro và giới hạn còn lại
- **Superuser PostgreSQL** (`postgres`, peer qua `kubectl exec`) vẫn đọc và sửa được bảng. Envelope bảo đảm superuser không đọc được nội dung thanh toán và mọi chỉnh sửa đều bị phát hiện khi đọc (AT-12b), nhưng không ngăn được việc xóa bản ghi.
- **`order-svc` vẫn lưu `amount` của đơn** (dữ liệu đơn hàng, không thuộc payload thanh toán). Payload envelope là phần đại diện cho dữ liệu nhạy cảm (thẻ/PAN ngoài đời thật).
- **Cắt đuôi log sau điểm neo cuối** (tối đa 60 s hoặc 100 bản ghi) không phát hiện được từ chuỗi. Phải dựa vào đối chiếu Vault audit (lần ký) và độ tươi của điểm neo.
- **Log cuối của pod bị xóa** có thể không kịp về Loki (đã quan sát được lúc Alloy lỗi). Cách giảm thiểu: điểm neo khi tắt + đối chiếu Vault.
- **Audit device của Vault chỉ ra stdout.** Nếu Loki/Alloy lỗi thì vẫn còn log container trên node. Chưa có audit device thứ hai (file/socket) để chịu lỗi.
- **Secret nền tảng vẫn tĩnh:** mật khẩu Keycloak/DB Keycloak, `grafana-admin`, khóa TLS của OPA/Keycloak/gateway/Vault (pki_int, 90 ngày). Không thuộc 5 service, nhưng là ứng viên cho GĐ6 (Vault Agent / pki_int TTL ngắn).
- **Khóa CA của k3s và khóa mã hóa Secret** (`encryption-config.json`) nằm trên đĩa cp-01. Snapshot EBS (đã mã hóa bằng KMS) cộng quyền KMS thì đọc được Secret K8s.
- **KEK cũ bị retire chỉ bằng `min_decryption_version`.** Muốn xóa hẳn vật liệu phiên bản cũ thì phải `transit/keys/payments-kek/trim` (chưa làm, để còn đường lui).

## 12. Cách chạy lại
```bash
make gd5-platform      # cert PostgreSQL, CSDL shop + vault_admin, vault/setup.sh, Loki/Alloy/Grafana + dashboard
make gd5-deploy        # registry v4 + 5 service
make gd5-verify gd5-tests gd5-tamper gd5-dbcreds rotate-kek
make gd5-dashboard gd5-audit gd5-secrets gd5-disk gd5-report
```
Bằng chứng ở [evidence/](evidence/). Bản thô ở [evidence/raw/](evidence/raw/): mỗi ca một dòng JSON, log service và Vault audit của từng lần chạy, bản dump Loki nén. Không có token: `gd5.sh` từ chối lưu nếu thấy JWT hoặc `hvs.`. Trạng thái giữa các bước (wDEK cũ là ciphertext) nằm ở `~/gd5-state` trên cp-01, ngoài repo.
