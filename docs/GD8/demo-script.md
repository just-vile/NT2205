# GĐ8 — Kịch bản demo Topic 26 (khoảng 15–17 phút)

Tài liệu này là kịch bản dùng khi bảo vệ trực tiếp và khi quay video. Mỗi cảnh ghi rõ:
- cảnh đó chứng minh invariant hoặc track nào;
- lệnh cần chạy;
- điều cần chỉ ra trên màn hình;
- câu dẫn gợi ý;
- phương án dự phòng khi lab gặp sự cố.

Mọi cảnh chạy trên cụm thật (3 EC2, k3s) và dùng đúng công cụ của bộ kiểm thử GĐ3–GĐ6. Vì vậy kết quả trên màn hình trùng với [evidence/D7_attacks.csv](../../evidence/D7_attacks.csv). Bản in của mỗi lần chạy tự lưu vào `docs/GD8/evidence/demo-<TS>/sceneN.txt`.

Thông điệp chính của buổi demo: **cùng một tấn công thành công trên baseline P0 nhưng bị chặn trên kiến trúc service identity**, và mỗi lần chặn đều có lý do gắn với SPIFFE ID, không gắn với IP.

## 0. Chuẩn bị (T − 30 phút)

| Bước | Lệnh | Kiểm tra |
|---|---|---|
| Bật lab, cập nhật IP SSH nếu mạng đổi | `make lab-up` (và `make lab-ip` nếu cần) | 3 EC2 `running` |
| Unseal Vault (3/5 mảnh Shamir từ laptop) | `make unseal` | `sealed: false` |
| Kiểm tra toàn bộ điều kiện | `make gd8-preflight` | 17 dòng ✔ (node, Vault, SPIRE, 6 ClusterSPIFFEID, TTL diễn tập đã gỡ, 5 service, OPA, Keycloak, PostgreSQL, Loki/Grafana, P0, pod demo) |
| Mở dashboard (terminal riêng, để chạy suốt buổi) | `make gd8-grafana` → http://localhost:3000, dashboard "NT2205 — Khóa, secret và audit (GĐ5)" | panel có dữ liệu |
| Chạy thử cảnh 1 để làm nóng exec/SSH | `make gd8-scene N=1` | chain `OK` |
| Mở sẵn các file sẽ chiếu | [docs/GD7/traceability.csv](../GD7/traceability.csv), [docs/GD6/evidence/at13-timeline-*.png](../GD6/evidence/), [docs/GD6/evidence/bench-latency-*.png](../GD6/evidence/) | — |

Bố trí màn hình: terminal A chạy các cảnh; terminal B dùng cho Grafana và cảnh 11 (cảnh 11 không cần cụm). Phông terminal tối thiểu 14 pt; nên dùng cửa sổ rộng ≥ 160 cột vì bảng SVID dài.

Không cần lab:
- `make gd8-offline` in tổng kết định lượng;
- `make gd8-offline N=k` in các ca đã ghi của cảnh k.

Hai lệnh này dùng khi mất mạng hoặc cụm lỗi giữa buổi.

## 1. Dòng thời gian

| # | Cảnh | Invariant / Track | Thời lượng | Lệnh |
|---|---|---|---|---|
| — | Mở đầu: ontology Service ≠ Instance ≠ Host, sơ đồ F0–F14 (slide) | — | 0:45 | — |
| 1 | Chuỗi tin cậy Root offline → Vault → SPIRE → SVID | F0, B0–B3, I3 | 1:15 | `make gd8-scene N=1` |
| 2 | Scale order-svc, payment-svc từ 0 | A, B; I1, I2, I8 | 1:30 | `make gd8-scene N=2` |
| 3 | AT-01 trên P0 rồi trên kiến trúc mới | A; I1 | 1:00 | `make gd8-scene N=3` |
| 4 | Kiểm đúng SPIFFE ID (AT-04, AT-03, TLS 1.2) | C; I2, I6, I9 | 1:00 | `make gd8-scene N=4` |
| 5 | Phát lại / sửa request qua proxy (AT-06, AT-07) | D; I4, I10 | 1:15 | `make gd8-scene N=5` |
| 6 | Authenticated-but-unauthorized, OPA ngừng (AT-08, AT-09) | E; I5 | 1:30 | `make gd8-scene N=6` |
| 7 | Keycloak → token exchange: sub, act, aud (AT-10, AT-11) | F; I7 | 1:45 | `make gd8-scene N=7` |
| 8 | KEK/DB theo SPIFFE ID, kiểm kê secret (AT-12, AT-14) | G, H; I3, I6 | 1:15 | `make gd8-scene N=8` |
| 10 | Tái dựng chuỗi gọi theo trace_id + kiểm chuỗi băm audit | I10 | 1:15 | `make gd8-scene N=10` |
| 9 | Thu hồi danh tính AT-13 + xoay KEK (terminal A, chạy nền ≈ 5 phút) | B, H; I8 | bắt đầu 0:15 | `make gd8-scene N=9` |
| 11 | Trong lúc chờ cảnh 9: tổng kết định lượng, ma trận truy vết (terminal B) | — | 2:30 | `make gd8-scene N=11` |
| 9 | Quay lại terminal A: đọc kết quả revocation-to-deny | I8 | 0:45 | — |
| — | Kết: giới hạn và rủi ro tồn dư | — | 0:30 | — |

Cảnh 10 chạy **trước** cảnh 9 có chủ ý:
- cảnh 10 cần trace của đơn hàng ở cảnh 7;
- trong cảnh 9, payment-svc bị thu hồi danh tính tạm thời. Mọi cảnh gọi payment-svc phải chạy xong trước đó.

Thời gian chờ của cảnh 9 (TTL diễn tập 2 phút) được dùng cho cảnh 11.

Nếu phải rút gọn còn khoảng 12 phút:
- bỏ cảnh 4 (cảnh 3 và 5 đã có các ý chính của Track C);
- chạy cảnh 9 với `GD8_SKIP_KEK=1`;
- ở cảnh 10 đặt `GD8_SKIP_AUDIT=1`, chỉ chiếu bảng kiểm chuỗi băm của lần chạy trước.

## 2. Các cảnh

### Cảnh 1 — Chuỗi tin cậy (F0, B0–B3)
**Lệnh:** `make gd8-scene N=1`

**Chỉ ra trên màn hình:**
1. Root CA P-384, hạn 10 năm. Khóa riêng nằm trong SoftHSM2 trên laptop và không có trên cụm (`make pki-show` nếu hội đồng muốn xem).
2. Intermediate trong Vault có `nameConstraints URI:nt2205.lab`, nên không ký được trust domain khác.
3. CA của SPIRE có hạn 24 giờ.
4. Leaf có đúng một URI SAN `spiffe://nt2205.lab/ns/shop/sa/order-svc`, `CA:FALSE` và TTL 1 giờ.
5. `openssl verify` trả `OK`. Khi bỏ Intermediate thì thất bại, chứng tỏ trust chỉ đến từ chain.
6. Selector của ClusterSPIFFEID payment-svc gồm namespace, service account và **digest image**. Không có selector IP nào.

**Câu dẫn:** "Một instance mới không được tin vì nó chạy trong VPC hay cụm này. Nó phải được SPIRE Agent attest (bằng chứng runtime khớp entry) thì mới nhận được SVID, và SVID chỉ sống 1 giờ."

### Cảnh 2 — Service ≠ Instance ≠ Host (Track A, B)
**Lệnh:** `make gd8-scene N=2`. Muốn chắc chắn thấy cold start: `make gd8-scene N=2 ARGS=cold` (chờ payment-svc về 0 pod, tối đa 10 phút; nên chạy trước giờ demo).

**Chỉ ra trên màn hình:**
- 3 pod order-svc có 3 IP khác nhau và 3 serial khác nhau (mỗi pod một khóa riêng) nhưng **cùng một SPIFFE ID**.
- Thời gian để 3 pod Ready là vài giây. Pod chỉ Ready khi đã có SVID.
- payment-svc (Knative) được đánh thức từ 0 pod. Request đầu tiên trả HTTP 200 sau vài giây, bao gồm cả thời gian cấp SVID.
- Dòng `svid_issued` cho biết số lần thử và thời gian từ lúc process khởi động tới khi có SVID.

**Câu dẫn:** "Policy của OPA, Vault và allowed_callers đều viết theo SPIFFE ID. Scale lên, scale về 0 hay đổi IP đều không phải sửa policy và không phải phát secret."

**Số đo GĐ6 để trích dẫn:** cold start trung vị **5,87 s** có SVID so với **1,37 s** không SVID. Chênh lệch nằm ở thời gian Agent attest pod mới (đánh đổi I2 với hiệu năng).

### Cảnh 3 — AT-01: tin theo IP và tin theo danh tính (I1)
**Lệnh:** `make gd8-scene N=3`

**Chỉ ra trên màn hình:**
- **P0:** pod `rogue/attacker` dùng API key dùng chung, đọc được từ env của *một* pod P0 bất kỳ, và nhận **HTTP 201**: tạo được thanh toán.
- **Kiến trúc mới:** cùng pod rogue, cùng subnet → bắt tay TLS thất bại; log server ghi `no_client_certificate`.
- Chứng chỉ tự ký mang đúng SPIFFE ID của order-svc → `chain_untrusted`.
- Trong sự kiện `authn` không có trường IP nào.

**Câu dẫn:** "Đây là khác biệt cốt lõi: P0 tin 'ai ở trong mạng 10.42.0.0/16 và có key'; kiến trúc mới chỉ tin chain về trust bundle và SPIFFE ID của peer."

### Cảnh 4 — Kiểm đúng SPIFFE ID, không chỉ kiểm CA (Track C)
**Lệnh:** `make gd8-scene N=4`

**Chỉ ra trên màn hình:**
- **AT-04:** report-svc có SVID hợp lệ (chain đúng, cùng CA) nhưng nhận `403 caller_not_permitted`, kèm `policy_version`.
- **Chiều ngược lại:** order-svc đòi đúng ID payment-svc. Khi Service/DNS bị trỏ sang gateway, client tự cắt kết nối (`spiffe_id_not_allowed`, peer = gateway) trước khi gửi request.
- **AT-03:** trust domain lạ `spiffe://evil.lab/...` → `chain_untrusted`. Không có federation nên không tin issuer nào khác (I9).
- Hạ cấp xuống TLS 1.2 → `tls_version_rejected`.

### Cảnh 5 — Danh tính và toàn vẹn xuyên proxy (Track D)
**Lệnh:** `make gd8-scene N=5`

Đường gọi là order-svc → gateway → Kourier → payment-svc. Proxy kết thúc TLS, nên request phải tự mang chữ ký RFC 9421 và JWT-SVID.

| Bước | Mong đợi |
|---|---|
| Gateway chuyển nguyên request (đối chứng) | lớp xác thực **chấp nhận**; PEP đòi token ủy quyền → `403 token_required` |
| AT-06 phát lại | `401 nonce_replay` |
| AT-07 sửa body, giữ digest | `401 content_digest_mismatch` |
| AT-07 sửa body, tính lại digest | `401 signature_invalid` |
| AT-07 đổi `X-User` alice → mallory | `401 signature_invalid` |
| AT-06 chỉ có JWT-SVID (bearer) | `401 signature_missing` |
| AT-06 rogue có JWT + chứng chỉ order-svc nhưng không có khóa riêng | `401 signature_invalid` |

**Câu dẫn:** "JWT-SVID một mình là bearer token. Ở đây nó bị buộc vào khóa riêng của X.509-SVID qua chữ ký, nên đánh cắp token là chưa đủ (I4)."

### Cảnh 6 — Authentication ≠ authorization, fail-closed (Track E)
**Lệnh:** `make gd8-scene N=6` (khoảng 1 phút do phải scale OPA về 0 rồi khôi phục; nếu Ctrl+C giữa chừng, trap vẫn khôi phục OPA).

**Chỉ ra trên màn hình:**
- **AT-08:** report-svc và gateway đều xác thực mTLS thành công nhưng nhận `403 caller_not_permitted`. Log `authz` có `caller` (SPIFFE ID), `action`, `policy_version` và `pdp_ms`.
- **AT-09:** OPA còn 0 pod. Luồng hợp lệ của alice nhận `403 pdp_timeout`, không mặc định cho phép. Sau khi khôi phục OPA, cùng request nhận `201`.

### Cảnh 7 — Ủy quyền theo RFC 8693 (Track F, I7)
**Lệnh:** `make gd8-scene N=7`

**Chỉ ra trên màn hình:**
- Token Keycloak của alice: `aud = order-svc`, `scope = openid orders:create payments:create`, `tenant = t-alpha`, TTL 300 s.
- Token do sts cấp:
  - `sub = alice`;
  - `act.sub = spiffe://…/order-svc`;
  - `aud` chỉ là payment-svc;
  - `scope` thu hẹp còn `payments:create`;
  - TTL 120 s;
  - `cnf.x5t#S256` là thumbprint SVID của order-svc;
  - `typ nt2205-delegation+jwt`, ký ES256 bằng khóa Vault Transit.
- AT-10: chuyển tiếp nguyên token người dùng → `401 delegation_typ_invalid`.
- AT-11: xin scope rộng hơn → `400 scope_exceeds_subject`; xin audience khác → `400 exchange_target_not_allowed`; report-svc dùng token của order-svc → `401 delegation_actor_mismatch`.
- Luồng dương đầy đủ trả `201`. `trace_id` được lưu lại cho cảnh 10.

**Câu dẫn:** "Scope_C ⊆ Scope_B ⊆ Scope_User và Audience_C = Service_C. Subject và actor tách riêng nên audit luôn biết ai hành động thay ai."

### Cảnh 8 — Khóa và secret theo danh tính (Track G, H)
**Lệnh:** `make gd8-scene N=8`

**Chỉ ra trên màn hình:**
- Số thẻ được lưu dạng envelope AES-256-GCM. wDEK có tiền tố `vault:vN:`, tức phiên bản KEK.
- **AT-12:**
  - report-svc đăng nhập Vault được bằng JWT-SVID của chính nó, nhưng unwrap DEK nhận `403 permission denied`;
  - report-svc đăng nhập role payment-svc → `invalid subject (sub) claim`;
  - pod rogue tự ký JWT → `failed to verify id token signature`;
  - report-svc đọc thẳng bảng payments → SQLSTATE `42501`.
- **Đối chứng:** report-svc nhận một user DB động `v-report-svc-…` (lease 900 s), qua TLS, và chỉ đọc được view tổng hợp.
- **AT-14:** 3 pod P0 cùng dùng Secret `p0-env` (API_KEY, DATABASE_URL). 5 service mới không dùng secret nào. Ngoại lệ duy nhất là chứng chỉ TLS biên của gateway.
  - Secret của các thành phần nền tảng còn tĩnh; đây là rủi ro tồn dư R-11.

### Cảnh 10 — Truy vết theo danh tính (I10)
**Lệnh:** `make gd8-scene N=10` (khoảng 40 s).

**Chỉ ra trên màn hình:**
- Dòng thời gian của **một** đơn hàng, lấy từ Loki theo `trace_id`:
  - gateway → order-svc (authn, token, authz) → sts (authz, delegation, khóa `sts-signing`);
  - → payment-svc (authn, delegation, authz, `key_use payments-kek vN`, `payment_created` với `db_user`) → order-svc `order_created`.
- Mỗi dòng có `svid_serial` và `policy_version`.
- Kiểm chuỗi băm: mọi chuỗi trong cửa sổ đều hợp lệ; số lần ký `transit/sign` ở Vault khớp số điểm neo; 9/9 cách sửa, xóa, chèn hay cắt đuôi log đều bị phát hiện.

**Câu dẫn:** "Sau autoscale, IP không còn ý nghĩa. Audit trả lời được service nào, instance nào, thay mặt ai, dùng credential, policy và phiên bản khóa nào."

### Cảnh 9 — Thu hồi và xoay vòng (I8) — chạy ở terminal A
**Lệnh:** `make gd8-scene N=9`. TTL diễn tập là 2 phút; `GD8_REVOKE_TTL=5m` cho đúng cấu hình của GĐ6.

Script chạy đúng diễn tập AT-13 của GĐ6 ([scripts/gd6/remote.sh](../../scripts/gd6/remote.sh) `at13`), có monitor mTLS mỗi giây:
1. Đặt TTL diễn tập: pod đang chạy nhận SVID mới sau vài giây, không restart.
2. Xoay vòng ở khoảng ½ TTL, 0 request lỗi.
3. **Thu hồi**: xóa ClusterSPIFFEID. Workload API ngừng cấp danh tính sau vài giây; SVID đã cấp vẫn dùng được tới `notAfter`.
4. **revocation-to-deny** ≤ TTL.
5. Cấp lại: phục hồi tại chỗ.

Sau đó script xoay `payments-kek`: rotate → thanh toán mới dùng vN+1 → Job rewrap → retire vN.

**Câu dẫn khi bắt đầu:** "SPIFFE không có CRL hay OCSP. Thu hồi nghĩa là ngừng cấp lại, nên cửa sổ tối đa bằng TTL. Trong lúc chờ, tôi trình bày tổng kết."

### Cảnh 11 — Tổng kết định lượng (terminal B, không cần cụm)
**Lệnh:** `make gd8-scene N=11` (hoặc `make gd8-offline`).

**Chỉ ra trên màn hình:**
- **Bộ tấn công:** 12/15 ca trên P0 thành công. Trong 3 ca còn lại, 1 ca là đối chứng không có key, 2 ca là IMDS (AT-15) bị chặn ở hạ tầng, nên P0 cũng hưởng biện pháp này; nói rõ điều đó. Kiến trúc mới chặn **98/98** ca tấn công, kèm 4 ca đối chứng/diễn tập, 0 lỗi.
- **Ma trận truy vết:** 23 dòng verified, 2 partial (TR-15 xoay vòng dưới tải, TR-26 PQ), 1 not_verified (TR-25 federation, Track I không làm).
- **Độ trễ p50:** P0 1,25 ms → mTLS 1,63 → mTLS + JWT + OPA 6,91 → đầy đủ + ủy quyền 17,76 ms. Phần lớn chi phí là token exchange (11,2 ms mỗi lần, do `jti` chỉ dùng một lần).
- **Track J:** X25519MLKEM768 thêm khoảng 2,3 KB mỗi lần bắt tay, p50 tăng khoảng 0,2 ms. **Chỉ claim PQ cho trao đổi khóa TLS**; chứng chỉ SVID vẫn dùng ECDSA.

Chiếu [traceability.csv](../GD7/traceability.csv), biểu đồ [bench-latency](../GD6/evidence/) và [at13-timeline](../GD6/evidence/).

### Kết (0:30)
- **Giới hạn:**
  - Track I chưa làm (SR-16 not verified, R-18);
  - WIMSE vẫn là Internet-Draft, nên chỉ dùng như hướng nghiên cứu;
  - PQ chỉ áp dụng ở lớp transport;
  - secret nền tảng còn tĩnh (R-11);
  - chiếm node wk-01 cho phép dùng các SVID trên node đó trong thời hạn TTL (R-02).
- Báo cáo đầy đủ: [docs/GD7/report.md](../GD7/report.md).

## 3. Dự phòng khi lab lỗi giữa buổi

| Sự cố | Cách xử lý |
|---|---|
| Một bước ra ✘ | Đọc lý do thực tế trên màn hình, rồi chạy `make gd8-offline N=k` để chiếu kết quả đã ghi của cùng ca. Sau buổi demo, xem `docs/GD8/evidence/demo-<TS>/sceneN.txt` |
| payment-svc không lên (Knative) | `ssh -F infra/ssh_config cp-01 kubectl -n shop get pods,ksvc`. Cảnh 3–8 tự đánh thức payment-svc; nếu vẫn không được, dùng `make gd8-offline` |
| Vault sealed (EC2 khởi động lại) | `make unseal` rồi `make gd8-preflight` |
| Cảnh 9 bị Ctrl+C | Trap của AT-13 khôi phục ClusterSPIFFEID. Kiểm bằng `make gd8-preflight` (dòng "TTL diễn tập đã gỡ") |
| Cảnh 6 bị Ctrl+C | Trap scale OPA về 1. Kiểm bằng `make gd8-preflight` (dòng OPA) |
| Mất mạng / SSH | Dùng toàn bộ `make gd8-offline` cùng video đã quay |

## 4. Câu hỏi hội đồng có thể hỏi (gợi ý trả lời)

| Câu hỏi | Ý trả lời và bằng chứng |
|---|---|
| Nếu kẻ tấn công lấy được SVID còn hạn thì sao? | Dùng được trong thời hạn TTL ≤ 1 giờ (R-02). Token ủy quyền bị buộc vào cert qua `cnf`, request bị buộc vào khóa riêng qua RFC 9421. Hướng giảm thiểu: giảm TTL, `agent evict`, attest bằng TPM |
| Vì sao không dùng CRL/OCSP? | SPIFFE chọn TTL ngắn thay cho thu hồi. Số đo: revocation-to-deny 298,2 s với TTL 300 s; Workload API ngừng cấp sau 9 s |
| SPIRE Server sập thì sao? | Diễn tập SD (GĐ6 §4.3): SVID đã cấp vẫn chạy, workload mới không có danh tính; đăng nhập Vault vẫn hoạt động suốt 67 s Server ngừng |
| Có PQC end-to-end không? | Không. Chỉ có hybrid KEM ở TLS 1.3 (RFC 10024), đo cục bộ. PKI vẫn dùng ECDSA. Chuyển sang ML-DSA cho SVID cần SPIRE và OpenSSL hỗ trợ |
| Federation đa cloud? | Chưa triển khai (TR-25). Thiết kế dự kiến: bundle endpoint `partner.lab` cùng ánh xạ namespace và audience trong OPA; mặc định không tin issuer lạ, đã kiểm ở AT-03 với evil.lab |
| Chi phí hiệu năng? | Bảng ở cảnh 11: mTLS +0,38 ms p50; tổng cộng +16,5 ms, chủ yếu do token exchange và OPA |
