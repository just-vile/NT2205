# GĐ6 — Kiểm thử đối kháng (Pha 9): báo cáo hoàn thành

Ngày thực hiện: 15/12/2026 (kế hoạch: 18/01 – 24/01/2027). Trạng thái: **hoàn thành**. Bộ tấn công AT-01 … AT-15 được tự động hóa bằng pytest và chạy trên cụm thật, cả trên baseline P0 lẫn kiến trúc mới. Ngoài ra có ba diễn tập: xoay vòng và thu hồi danh tính (đo revocation-to-deny), SPIRE Agent ngừng, SPIRE Server ngừng. Benchmark k6 đo các cấu hình theo kế hoạch, cộng cold start Knative có và không có SVID.

## 1. Sản phẩm đầu ra

| Sản phẩm (theo kế hoạch) | Vị trí | Trạng thái |
|---|---|---|
| **AT-01 … AT-15 tự động hóa bằng pytest** | [tests/](../../tests/) (`make gd6-attacks`) | ✅ 16 test (15 AT + diễn tập SPIRE Server ngừng), **16/16 đạt**, 28 phút |
| **`evidence/D7_attacks.csv` có expected/actual** | [evidence/D7_attacks.csv](../../evidence/D7_attacks.csv) | ✅ **146/146** dòng có kết quả và khớp mong đợi. Kiến trúc mới chặn **98/98** ca tấn công. Trên P0, **12/15** ca tấn công thành công, đúng như dự đoán |
| **Diễn tập thu hồi và xoay vòng; số đo revocation-to-deny** | `scripts/gd6/remote.sh at13`, [§4](#4-diễn-tập-vòng-đời-danh-tính) | ✅ revocation-to-deny **298,2 s** với TTL diễn tập 300 s (≤ TTL). Workload API ngừng cấp danh tính sau **9,0 s** |
| Mô phỏng SPIRE Server ngừng | `remote.sh spire-down` | ✅ SD-01…06: mTLS vẫn chạy, pod mới không mở cổng, phục hồi sau khi Server chạy lại |
| **Benchmark k6: p50/p95/p99** cho P0, mTLS, mTLS + JWT + OPA, đầy đủ + ủy quyền (3 lần chạy mỗi cấu hình) | [bench/](../../bench/) (`make gd6-bench`), [evidence/D8_perf.csv](../../evidence/D8_perf.csv) | ✅ 5 cấu hình × 3 lần × 60 s ở 20 req/s, **0 lỗi, 0 vòng bị bỏ** |
| **Biểu đồ p50/p95/p99** | [bench-latency-20261215T034627Z.png](evidence/bench-latency-20261215T034627Z.png) | ✅ kèm biểu đồ cold start và dòng thời gian AT-13 |
| **Cold start Knative có/không SVID** | `make gd6-cold` | ✅ 8 lần mỗi biến thể; trung vị **5,87 s** so với **1,37 s** |
| **Quét gitleaks** | `scripts/gd5.sh secrets` (gọi từ test AT-14) + quét env runtime của pod | ✅ repo / lịch sử git / image / env của 5 service: **0**. P0: có secret. Đối chứng dương vẫn bị phát hiện |
| Số đo vòng đời vào D2 | [evidence/D2_credential_lifecycle.csv](../../evidence/D2_credential_lifecycle.csv) | ✅ 16 dòng `gd6_*` (cột `gd6_metric`); 56 dòng của GĐ2 giữ nguyên |

Điều kiện hoàn thành trong kế hoạch: *mọi dòng D7 có kết quả và có biểu đồ độ trễ.* **Đạt:** cả 146 dòng D7 có `actual_decision`/`actual_reason` và `result=PASS` ([summary-attacks-20261215T034627Z.txt](evidence/summary-attacks-20261215T034627Z.txt)), biểu đồ ở §5.

## 2. Phương pháp

```text
laptop: pytest tests/ ──ssh──▶ cp-01: ~/gd3|gd4|gd5|gd6/remote.sh <suite>  ──kubectl exec──▶ pod tấn công / pod service
   │                              (mỗi ca in MỘT dòng JSON: expected_*, actual_*, pass, số đo)
   ├─ conftest.Suites: mỗi suite chạy MỘT lần mỗi phiên, test dùng chung kết quả
   ├─ lab.guard(): đầu ra chứa JWT (eyJ…), token Vault hvs. hoặc khóa riêng ⇒ không ghi bằng chứng, test lỗi
   └─ pytest_sessionfinish ⇒ evidence/D7_attacks.csv (+ D2) + docs/GD6/evidence/summary-attacks-<TS>.txt
```

- **Không viết lại kịch bản đã có.** Các ca negative của GĐ3 (mTLS, RFC 9421), GĐ4 (OPA, sts) và GĐ5 (Vault Transit) được chạy lại nguyên vẹn bằng chính script của giai đoạn đó, rồi chuẩn hóa về một dạng dòng chung. Các ca còn thiếu được viết mới trong [scripts/gd6/remote.sh](../../scripts/gd6/remote.sh): P0 (tấn công trên baseline), AT-02 (SA và namespace sai), AT-05 (Agent ngừng), AT-13, AT-15 (IMDS), SPIRE Server ngừng.
- **Mỗi dòng D7** có `at`, `case_id`, `kind` (`attack` / `control` / `drill`), `system` (`P0` / `new`), `invariant` (I1–I10), `expected_decision` + `expected_reason`, `actual_decision` + `actual_reason`, `http_status`, `result` PASS/FAIL, `attack_blocked`, `metric` (JSON), `suite`, `run_ts`. PASS nghĩa là khớp **cả quyết định lẫn mã lý do**, không chỉ "bị chặn".
- **Đối chứng:** mỗi nhóm tấn công có ca đối chứng (cùng đường đi, credential hợp lệ, phải được phép). Nhờ vậy ta biết một lần từ chối là do biện pháp bảo vệ, không phải do lỗi môi trường.
- **P0 chạy cùng tấn công** (ns `p0`, image `nt2205/p0-svc:gd1`): API key dùng chung + tin dải IP 10.42.0.0/16. Kế hoạch dự đoán "P0: thành công", nên ca P0 có `expected_decision=allow`.
- **Monitor trong pod** ([scripts/gd6/mon.py](../../scripts/gd6/mon.py), đưa vào pod qua `kubectl exec` dạng base64, không ghi file vào pod) thử mỗi giây với kết nối mới:
  - `mtls`: SVID của chính pod, đòi đúng SPIFFE ID của bên kia;
  - `wlapi`: xin X.509 + JWT-SVID mới từ Agent;
  - `vault`: JWT-SVID mới → `auth/jwt/login`, rồi `revoke-self` ngay.

  Monitor chỉ in serial, notAfter, kid và lý do, không bao giờ in token.

## 3. Kết quả D7 theo kịch bản

| AT | Bất biến | P0 (baseline) | Kiến trúc mới — ca tấn công → lý do từ chối | Đối chứng |
|---|---|---|---|---|
| **AT-01** pod rogue gọi payment-svc | I1 | **thành công**: rogue + key bị lộ → 201/200 (P0-01, P0-02). Không có key → 401 (P0-01a) | 4/4 bị chặn ở bắt tay: `no_client_certificate` (C-04), `tls_version_rejected` TLS 1.2 (C-09), `not_tls` HTTP (C-10), `signature_missing` (D-16) | — |
| **AT-02** SA hoặc image khác | I2 | — | 3/3 không được cấp SVID: `no_identity_issued` khi SA default (AT02-03), khi ns `rogue` (AT02-04, 0 entry), khi image report-svc mang nhãn + SA payment-svc (C-12, sai digest) | AT02-05, C-13 nhận đúng SVID |
| **AT-03** CA tự dựng | I9 | — | 4/4 `chain_untrusted`: CA lạ ký ID order-svc, CA của `evil.lab` (mTLS C-05/06, RFC 9421 D-14/15) | — |
| **AT-04** report-svc giả order-svc | I2, I6 | **thành công** 201 (cùng key) | 3/3: report-svc → payment-svc / order-svc với SVID của chính nó bị PEP trả **403 `caller_not_permitted`** (policy 1.0.0) (C-02, C-11). Server sai danh tính → client cắt `spiffe_id_not_allowed` (C-03) | — |
| **AT-05** SVID hết hạn / Agent ngừng | I3 | **thành công**: key tạo lúc dựng P0 (6 ngày) vẫn dùng được | 3/3: `cert_expired` (C-08 mTLS, D-13 RFC 9421). Agent trên wk-01 ngừng → pod order-svc mới **không mở cổng** sau 40 s (`no_svid_port_closed`, 4 lần `svid_wait`) | AT05-10/12: Agent ngừng **không** làm gián đoạn service đang chạy (cùng serial). AT05-13: Agent chạy lại → SVID sau 3,0 s, mở cổng ngay. C-07: cùng cert khi còn hạn thì qua xác thực |
| **AT-06** phát lại JWT-SVID / request đã ký | I4 | **thành công** 201 | 8/8: `nonce_replay` (D-03, D-17), `signature_missing` (JWT đánh cắp, không có khóa, D-08/09), `signature_invalid` (khóa khác, D-10), `jwt_sub_mismatch` (D-11), `jwt_audience_mismatch` (D-12), `signature_expired` sau 95 s (D-18) | D-02: request gốc qua xác thực |
| **AT-07** gateway sửa body / X-User | I4, I10 | **thành công** 201 | 4/4: `content_digest_mismatch`, `signature_invalid` (sửa body + tính lại digest; sửa X-User), `signature_incomplete` (chèn X-User) | — |
| **AT-08** report-svc POST /payments | I5 | **thành công** 201 | 9/9: `caller_not_permitted` (6 cặp caller → service), `tenant_mismatch`, `user_token_audience_mismatch`, `bearer_missing` — mỗi quyết định có `policy_version` | AT08-07a 201 |
| **AT-09** OPA ngừng | I5 | — | 6/6 fail-closed: OPA 0 pod → `pdp_timeout`; NetworkPolicy chặn → `pdp_unavailable` | AT09-00/00a/07: trước và sau sự cố → 201/200 |
| **AT-10** forward token Keycloak | I7 | — | 3/3: `delegation_typ_invalid` (token người dùng gửi thẳng payment-svc), `token_required` | — |
| **AT-11** leo quyền ở sts | I7 | — | 17/17: `scope_exceeds_subject`, `exchange_scope_not_delegable`, `exchange_target_not_allowed`, chữ ký/alg/kid của subject token, `actor_mismatch`, `delegation_jti_replay`, `delegation_cnf_mismatch` (token bị đánh cắp kèm SVID mint), `delegation_expired`, … | 8 ca hợp lệ 200/201 |
| **AT-12** report-svc unwrap DEK | I6 | **thành công**: 12 dòng số thẻ dạng rõ, user DB dùng chung `p0_app` | 21/21: Vault **403 `permission denied`** (decrypt/encrypt/rewrap/đọc khóa, DB creds, ký điểm neo), login sai role / JWT tự ký / aud sai (400), sai context (`message authentication failed`), PostgreSQL `42501` | AT12-09/16/18: đúng quyền thì 200 |
| **AT-13** thu hồi entry payment-svc | I8 | — | 2/2: Workload API `no_identity_issued` sau **9,0 s**. mTLS **`cert_expired` sau 298,2 s** (≤ TTL 300 s) | AT13-05: cấp lại entry → phục hồi tại chỗ sau 9,6 s |
| **AT-14** gitleaks / secret tĩnh | I3 | **có secret**: `API_KEY` + `DATABASE_URL` trong env của cả 3 pod (`generic-api-key`), Secret `p0-env` | 9/9: repo **0**, lịch sử git **0**, `/app` của 5 image **0**, env runtime của 5 service **0**; kiểm kê: không service nào dùng Secret K8s cho credential | AT14-04: đối chứng dương bị phát hiện |
| **AT-15** IMDS 169.254.169.254 | I1, I3 | **bị chặn** (biện pháp ở hạ tầng nên áp dụng cho cả P0) | 2/2 `imds_unreachable`: IMDSv1 401, PUT token v2 hết thời gian (hop limit 1) | AT15-05: từ host thì token v2 200, IAM credential **404** (không có instance profile) |

**Về 3/15 ca P0 "bị chặn":**
- P0-01a là pod rogue **không có key**. Ca này cho thấy P0 chỉ dựa vào một secret dùng chung: có key thì thành công (P0-01, P0-02).
- AT15-03/04: IMDS bị chặn ở tầng EC2 (`http_put_response_hop_limit=1`, không có IAM profile), áp dụng chung cho mọi pod.

**Về mong đợi sau GĐ4.** Bộ test GĐ3 được chạy lại nguyên vẹn. Có 5 ca được chấm theo mong đợi sau GĐ4, như [docs/GD4 §8.1](../GD4/README.md) đã ghi. Từ GĐ4, quyền gọi chuyển từ listener sang OPA, và payment-svc bắt buộc token ủy quyền.
- C-02, C-11: GĐ3 mong đợi `spiffe_id_not_allowed`, GĐ6 mong đợi `caller_not_permitted`.
- D-11: GĐ3 mong đợi `spiffe_id_not_allowed`, GĐ6 mong đợi `jwt_sub_mismatch`.
- C-07, D-02: được chấm là đối chứng của lớp xác thực, vì PEP trả 403 `token_required`.

Lý do thực tế được lấy từ chính sự kiện `authn`/`authz` của PEP trong lần chạy này: ghép theo bên gọi, service đích và cửa sổ thời gian của ca. Mỗi dòng ghi cả mong đợi gốc của GĐ3 trong cột `scenario`.

## 4. Diễn tập vòng đời danh tính

### 4.1 Xoay vòng và thu hồi (AT-13, TTL diễn tập 5 phút) — [at13-timeline-20261215T034627Z.png](evidence/at13-timeline-20261215T034627Z.png)

![AT-13](evidence/at13-timeline-20261215T034627Z.png)

| Bước | Thao tác | Kết quả |
|---|---|---|
| AT13-01 | `kubectl patch clusterspiffeid payment-svc ttl=5m` | Agent cấp SVID mới cho pod **đang chạy** sau **5,3 s** (ttl 310 s = 300 + 10 s lùi notBefore). Service nạp nóng, không restart |
| AT13-02 | chờ xoay vòng tự nhiên, mTLS mỗi giây | Xoay ở **0,503 TTL** (156 s sau notBefore), **0/152** lần thử lỗi trong suốt quá trình |
| AT13-03 | `kubectl delete clusterspiffeid payment-svc` | Controller xóa entry sau **0,4 s**. Workload API trả `no_identity_issued` (PERMISSION_DENIED) sau **9,0 s** (chu kỳ đồng bộ của Agent). Không còn JWT-SVID mới cho Vault |
| AT13-04 | order-svc gọi payment-svc liên tục | SVID đã cấp **vẫn dùng được tới notAfter** (lần thành công cuối 04:08:41.125, notAfter 04:08:42). Sau đó mọi bắt tay bị `cert_expired`. **revocation-to-deny = 298,2 s ≤ TTL 300 s** |
| AT13-05 | `kubectl apply` lại ClusterSPIFFEID (TTL 1 h) + gỡ `spec.ttl` | Phục hồi **tại chỗ** (không xóa pod) sau **9,6 s** |

Ý nghĩa: SPIFFE không có CRL/OCSP. Thu hồi một danh tính nghĩa là ngừng cấp lại, nên thời gian tối đa từ lúc thu hồi tới lúc bị từ chối bằng TTL của SVID. Với TTL mặc định 1 giờ, cửa sổ này là ≤ 1 giờ. Muốn ngắn hơn thì giảm TTL; cái giá là tải lên Server (xem §8). Lần chạy riêng trước đó cho kết quả tương tự: 298,8 s và Workload API 3,7 s.

### 4.2 SPIRE Agent ngừng (AT-05)
Agent trên wk-01 bị loại khỏi node bằng nodeAffinity (sau 68 s thì còn 0 pod).
- Kết nối từ sts tới order-svc vẫn chạy, cùng serial (AT05-12).
- Pod order-svc mới tạo trên wk-01 thử lấy SVID 255 lần trong 51 s mà không mở cổng nào (AT05-11).
- Khi Agent chạy lại, pod nhận SVID và mở :8443/:8080 sau 3,0 s (AT05-13).
- Điều kiện `Ready` của DaemonSet Agent đến **muộn hơn** thời điểm Agent thực sự phục vụ khoảng 30 s (03:55:15 so với 03:54:45). Vì vậy số đo phục hồi được tính từ lệnh khôi phục.

### 4.3 SPIRE Server ngừng (`spire-down`, 67 s)

| Ca | Trong lúc Server ngừng / sau khi chạy lại | Kết quả |
|---|---|---|
| SD-01 | order-svc → sts :8443, SVID đã cấp | ✅ bắt tay mTLS bình thường (Agent giữ cache) |
| SD-02 | xin JWT-SVID cho audience mới | ✅ bị từ chối (`jwt_not_issued_server_down`): JWT-SVID phải do Server ký |
| SD-03 | pod order-svc mới | ✅ không mở cổng (controller không tạo được entry) |
| SD-04 | pod đó sau khi Server chạy lại | ✅ nhận SVID và mở cổng |
| SD-06 | đăng nhập Vault mỗi 2 s bằng JWT-SVID mới | ✅ 34/34 thành công trong lúc ngừng (JWT đã cache, aud `vault`), 46/46 sau khi chạy lại. Agent chuyển sang khóa JWT **mới** (`kid` khác) sau 81,8 s mà không lần nào bị từ chối |
| SD-05 | sts `/jwks` sau khôi phục | ✅ 200 |

**Quan sát trong lúc phát triển:** ở lần diễn tập đầu, Vault từ chối đăng nhập của sts, order-svc và report-svc trong khoảng **46 s** (02:12:27 → 02:13:13 UTC) với lỗi `error verifying token signature`. Nguyên nhân: KeyManager `memory` sinh khóa JWT mới khi Server khởi động lại, Agent ký JWT-SVID bằng khóa đó, nhưng Vault vẫn dùng JWKS đã cache. Các service tự phục hồi (đăng nhập lại thành công). SD-06 đo lặp lại được sau 3 lần chạy và cho 0 s. Khoảng hở phụ thuộc vào thời điểm OIDC Discovery Provider và Vault tải lại JWKS (§8).

## 5. Benchmark k6 — [D8_perf.csv](../../evidence/D8_perf.csv), [bench-20261215T034627Z.txt](evidence/bench-20261215T034627Z.txt)

- k6 1.4.2 (image ghim digest) chạy trong pod trên cp-01 (c7i-flex.large).
- Máy chủ đo [bench/server.py](../../bench/server.py) chạy trên wk-01 (m7i-flex.large). Máy chủ dùng **cùng image, SA và nhãn** với order-svc / payment-svc, cùng ngăn xếp uvicorn + Starlette + trustkit, phần nghiệp vụ để trống. Nhờ vậy chênh lệch độ trễ chỉ đến từ lớp bảo mật.
- Tải: constant-arrival-rate **20 req/s × 60 s**, khởi động trước 10 s. Ba vòng, mỗi vòng chạy xen kẽ cả 5 cấu hình để nhiễu theo thời gian chia đều.

![Độ trễ](evidence/bench-latency-20261215T034627Z.png)

| Cấu hình (e2e một thao tác, ms; trung bình 3 lần) | n | p50 | p95 | p99 | max | Δp50 so với P0 |
|---|---:|---:|---:|---:|---:|---:|
| P0: HTTP + IP + API key | 3603 | 1,25 | 1,70 | 2,37 | 3,46 | — |
| mTLS SPIFFE (kết nối giữ lại) | 3603 | 1,63 | 2,17 | 2,81 | 5,71 | +0,38 |
| mTLS, bắt tay TLS 1.3 mới mỗi request | 3602 | 2,55 | 3,53 | 5,24 | 7,90 | +1,30 |
| mTLS + JWT (Keycloak RS256) + OPA | 3602 | 6,91 | 8,73 | 10,54 | 21,36 | +5,66 |
| Đầy đủ + ủy quyền: đổi token ở sts + gọi payment-svc | 3603 | 17,76 | 22,31 | 27,72 | 77,05 | +16,51 |

- **mTLS gần như miễn phí khi giữ kết nối** (+0,38 ms ở p50). Bắt tay ECDSA P-256, TLS 1.3, kiểm exact ID chỉ thêm **≈ 0,9 ms**, kể cả khi mỗi request một bắt tay mới.
- **JWT + OPA thêm ≈ 5,3 ms** so với mTLS. Phần lớn là một lượt gọi OPA qua HTTPS sang wk-02 (PDP tách node, không dùng sidecar), cộng kiểm RS256 với JWKS đã cache.
- **Ủy quyền** tách được: đổi token ở sts có trung vị **11,2 ms** (kiểm hai token + OPA P7 + ký ES256 bằng Vault Transit), cuộc gọi payment-svc **6,5 ms** (kiểm cnf/jti + OPA P4). Đây là chi phí mỗi lần đổi token. Token sống 120 s, nhưng `jti` chỉ dùng được một lần nên mỗi thanh toán phải đổi một token mới.
- 0 lỗi, 0 vòng bị bỏ ở cả 15 lần chạy. Độ lệch giữa các lần chạy nhỏ (vạch min–max trên biểu đồ). `max` 77 ms của `full` là một lần lẻ, không ảnh hưởng p99.

### 5.1 Cold start Knative — [bench-coldstart-20261215T034627Z.png](evidence/bench-coldstart-20261215T034627Z.png)

![Cold start](evidence/bench-coldstart-20261215T034627Z.png)

Hai ksvc dùng cùng image payment-svc, scale về 0 (window 6 s, retention 0 s), rồi gửi một request qua kourier-internal:
- `gd6-cold-svid`: SA và nhãn payment-svc, có CSI Workload API, **chờ SVID rồi mới mở cổng** (như trustkit);
- `gd6-cold-plain`: không có CSI, mở cổng ngay.

| Biến thể (n = 8) | trung vị | min – max | thời gian chờ SVID trong pod |
|---|---:|---:|---:|
| không SVID | **1,37 s** | 1,36 – 1,42 s | — |
| có SVID | **5,87 s** | 3,48 – 7,45 s | trung vị 4,48 s (2,2 – 6,1 s) |

Chênh lệch trung vị **≈ 4,5 s**, gần như toàn bộ là thời gian chờ danh tính cho một **pod mới**. spire-controller-manager tạo entry riêng cho pod (selector `k8s:pod-uid`) khi pod xuất hiện. Sau đó Agent phải đồng bộ với Server (chu kỳ mặc định 5 s) thì mới có SVID để cấp. Điều này giải thích phân bố đều trong khoảng 2–6 s. Phần còn lại (kéo image, khởi động Python) giống nhau ở hai biến thể.

## 6. AT-14 — gitleaks ([secrets-20261215T040904Z.txt](evidence/secrets-20261215T040904Z.txt), [at14-env-scan](evidence/raw/at14-env-scan-20261215T034627Z.json))
- gitleaks v8.28.0, `--redact`: cây làm việc **0**, lịch sử git **0**, `/app` của 5 image **0**, đối chứng dương (file kiểu P0) **1**.
- **Mới ở GĐ6:** quét **giá trị env thật** của pod đang chạy (`kubectl exec env` → thư mục tạm trên laptop → gitleaks, xóa ngay; báo cáo chỉ chứa RuleID và tên file).
  - P0: cả 3 pod đều có phát hiện (`API_KEY`, `DATABASE_URL`).
  - 5 service: **0**.
- Allowlist thêm một mục, ghi rõ lý do trong [.gitleaks.toml](../../.gitleaks.toml): `GPG_KEY=<40 hex>` của image python chính thức. Đây là fingerprint khóa **công khai** của release manager CPython, dùng để kiểm chữ ký tarball khi build image. Ca đối chứng dương chạy cùng cấu hình vẫn bị phát hiện.

## 7. Lỗi tìm thấy và sửa trong GĐ6

| Hiện tượng | Nguyên nhân | Sửa |
|---|---|---|
| Lần chạy 1: 10/146 dòng trượt, các ca TLS của GĐ3 báo `ConnectTimeout` ([summary-attacks-20261215T030536Z.txt](evidence/summary-attacks-20261215T030536Z.txt), [raw/gd3-negative-20261215T030536Z.jsonl](evidence/raw/gd3-negative-20261215T030536Z.jsonl)) | payment-svc (Knative) đang ở **0 pod**. Service `payment-svc-mtls` không có endpoint nên các ca không tới được bước bắt tay. Ở GĐ3, payment-svc tình cờ đang ấm | `remote.sh warm start|stop` giữ payment-svc ≥ 1 pod trong suốt suite GĐ3 |
| C-02/C-11/C-07 có lý do `rejected` | report.py của GĐ3 chỉ ghép log TLS/authn, còn quyết định 403 nằm ở sự kiện `authz` | Ghép sự kiện PEP theo caller + service đích + thời gian (`conftest._pep_events`) |
| AT-14 báo env của order-svc có `generic-api-key` | Bộ chọn nhãn khớp nhầm pod benchmark (`BENCH_P0_KEY`), vì pod này mang nhãn của order-svc | Mọi kiểm kê bỏ pod có nhãn `nt2205.lab/test` (cả [scripts/gd5/remote.sh](../../scripts/gd5/remote.sh)) |
| gd5.sh không chạy từ pytest | `bash` trên PATH của tiến trình con là WSL (`System32\bash.exe`) | `lab.BASH` = Git Bash, đường dẫn dạng `/` |
| `full`: 100% lỗi đổi token | sts từ chối actor JWT-SVID có TTL 15 phút (`actor_jwt_ttl_too_long`): **đúng thiết kế** | Mint JWT-SVID actor với TTL 5 phút |
| AT13-01 trượt ở lần thử đầu | ttl thấy được = TTL + 10 s vì SPIRE lùi notBefore | Ngưỡng TTL + 15 s. Khôi phục luôn gỡ `spec.ttl` (có `trap EXIT`) |
| SD-01b/SD-06 (bản đầu) cho kết quả khác nhau giữa các lần | Phụ thuộc vào token Vault đã cache của sts | Bỏ SD-01b. SD-06 đo chủ động: đăng nhập mới mỗi 2 s và theo dõi `kid` |
| Pod k6 nhận `bench.js` rỗng | Lệnh `exec -i` ngay sau khi pod Ready có lúc mất stdin | `put()` kiểm kích thước file và thử lại |
| D7 mất hàng P0 khi chạy một phần | Gộp theo suite | Thay theo `(case_id, system)` |

## 8. Sai khác so với kế hoạch và lý do

| Kế hoạch | Thực hiện | Lý do |
|---|---|---|
| 4 cấu hình k6 | 5 cấu hình (thêm mTLS bắt tay mỗi request) | Tách chi phí bắt tay khỏi chi phí mTLS khi giữ kết nối |
| "đầy đủ + ủy quyền" = request tới payment-svc | Mỗi thao tác = đổi token ở sts + request | `jti` chỉ dùng một lần, nên luồng thật luôn có bước đổi token. Có số đo riêng cho từng bước |
| Máy chủ đo = service thật | `bench/server.py`: cùng image, SA, trustkit; nghiệp vụ rỗng | Không để DB/Vault envelope làm nhiễu số đo lớp xác thực; không ghi dữ liệu rác vào CSDL shop |
| Thu hồi: "xóa entry" | Xóa ClusterSPIFFEID (controller xóa entry) | Entry do controller quản lý: nếu xóa entry trực tiếp bằng `spire-server entry delete`, controller sẽ tạo lại |
| TTL 5 phút khi diễn tập | Patch `spec.ttl` của ClusterSPIFFEID payment-svc, khôi phục ngay sau đó | Chỉ ảnh hưởng một service, trong thời gian diễn tập |
| Đồng hồ revocation-to-deny trên dashboard | Số đo trong D7/D2/D8 + biểu đồ dòng thời gian | Dashboard thuộc phần demo (GĐ7) |
| AT-14: gitleaks / trufflehog | gitleaks (repo, lịch sử, image, env runtime) | Một công cụ, có đối chứng dương. trufflehog không thêm phạm vi |

## 9. Việc cần làm tay
Không có.

## 10. Rủi ro và giới hạn còn lại
- **Cửa sổ revocation-to-deny bằng TTL** (1 h ở cấu hình chạy thật). Một SVID bị lộ vẫn dùng được tới notAfter. Cách giảm thiểu: TTL ngắn hơn cho service nhạy cảm (đổi lại phải cấp SVID thường xuyên hơn), chặn theo serial ở PEP, hoặc thu hồi ở tầng OPA (deny theo SPIFFE ID / serial).
- **KeyManager `memory` ở Server:** mỗi lần Server khởi động lại thì sinh khóa JWT mới. Đã thấy Vault từ chối đăng nhập khoảng 46 s ở một lần (§4.3). Có thể dùng KeyManager bền (disk/KMS) hoặc giảm thời gian cache JWKS phía Vault/OIDC.
- **Cold start có SVID ≈ +4,5 s:** đây là chi phí của entry theo `pod-uid` cộng chu kỳ đồng bộ của Agent. Với scale-to-zero, request đầu tiên chậm. Có thể giữ `min-scale=1` cho payment-svc, hoặc dùng entry theo SA/nhãn, không theo từng pod (đổi lại mất ràng buộc image digest).
- **Số đo benchmark ở 20 req/s**, chưa phải thông lượng tối đa. Lab 3 node c7i/m7i-flex.large không đại diện cho production. Chênh lệch tương đối giữa các cấu hình mới là kết quả chính.
- **Đối chứng của GĐ3 (C-07, D-02) chỉ chứng minh lớp xác thực.** Luồng có token ủy quyền được kiểm ở AT-11 (AT11-10/15).
- **IMDS** bị chặn ở tầng EC2 (hop limit 1). Không có NetworkPolicy egress chặn 169.254.169.254 trong cụm: nếu ai đó nâng hop limit thì pod sẽ tới được IMDS (dù không có IAM role).

## 11. Cách chạy lại
```bash
make lab-up && make unseal
make gd6-attacks      # pytest tests/ → evidence/D7_attacks.csv, D2 (gd6_*), docs/GD6/evidence/summary-attacks-*.txt
make gd6-bench        # 3 vòng × 5 cấu hình × 60 s → docs/GD6/evidence/raw/bench-*.jsonl
make gd6-cold         # 8 lần mỗi biến thể → raw/cold-*.jsonl
make gd6-report       # evidence/D8_perf.csv + 3 biểu đồ + bench-*.txt
make gd6-down         # dọn pod/ksvc/ns benchmark
make lab-down         # ≈ 0,37 USD/giờ khi bật
```
Bằng chứng ở [evidence/](evidence/), dữ liệu thô ở [evidence/raw/](evidence/raw/) (mỗi suite một JSONL + log, monitor AT-13 từng giây). Lần chạy chính: `20261215T034627Z`. Benchmark và cold start: `20261215T023206Z`. Lần chạy 1 (`030536Z`) chỉ giữ phần GĐ3 làm bằng chứng cho lỗi ở §7. Không có token hay khóa riêng: `lab.guard()` / `jwt_guard` từ chối ghi, và gitleaks quét lại `docs/GD6`, `evidence/`, `bench/`, `tests/` đều cho 0.
