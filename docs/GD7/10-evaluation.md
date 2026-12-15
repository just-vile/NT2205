# Pha 10 — Evaluation & Security Evidence (A10)

Phiên bản: GĐ7, 15/12/2026. Tài liệu này trả lời các câu hỏi Pha 10 của guideline: yêu cầu nào đã kiểm chứng, kiểm chứng một phần hay chưa kiểm chứng; test nào làm bằng chứng cho yêu cầu nào; giả định nào chưa được kiểm; rủi ro nào còn lại; có những đánh đổi gì; và phải đổi gì nếu kẻ tấn công mạnh hơn hoặc môi trường triển khai khác.

Các file liên quan:

- Ma trận máy đọc: [traceability.csv](traceability.csv) (26 dòng) và [sr-status.csv](sr-status.csv) (17 SR).
- Kết quả kiểm tự động: [evidence/trace-check.txt](evidence/trace-check.txt), chạy bằng `make gd7-trace`.
- Bằng chứng thô: [evidence/](../../evidence/) D1–D9.

## 1. Phương pháp gán trạng thái

Mỗi dòng ma trận đi theo chuỗi **Threat → Invariant → SR → CR → Mechanism → Implementation control → Test → Evidence**, đúng mẫu ở §4 của guideline. Riêng cột Invariant là phần bổ sung theo đặc tả Topic 26.

| Trạng thái | Điều kiện | Ai kiểm |
|---|---|---|
| `verified` | Có test chạy trên cụm thật, kết quả khớp mong đợi về **cả quyết định lẫn mã lý do**. Mọi ca tấn công trên kiến trúc mới bị chặn, mọi ca đối chứng được phép. Mọi file bằng chứng trích dẫn đều tồn tại | [scripts/gd7/build.py](../../scripts/gd7/build.py) `trace`: đếm lại từ D7, kiểm từng đường dẫn |
| `partial` | Cơ chế đã kiểm, nhưng tiêu chí kiểm chứng của SR chưa đạt đủ (thiếu điều kiện, thiếu môi trường) | Ghi rõ phần thiếu ở cột `result` / `gap` |
| `not_verified` | Không có test (track tùy chọn chưa làm) | — |

Trạng thái của SR **không gán tay**. Checker suy nó theo nguyên tắc "mắt xích yếu nhất": SR nhận trạng thái thấp nhất trong các dòng trích dẫn SR đó. Checker báo lỗi (thoát mã 1) trong các trường hợp sau:

- giá trị trong `sr-status.csv` khác với giá trị suy ra;
- một threat (T-01…T-19), SR, CR, cơ chế (M1…M17) hay invariant (I1…I10) không có dòng nào;
- một dòng `verified` có ca D7 FAIL, có tấn công lọt, hoặc thiếu file bằng chứng.

Để chắc checker không "luôn đạt", ta chạy kiểm thử đột biến: đổi TR-25 thành `verified`, trỏ một file bằng chứng sang tên không tồn tại, xóa T-02. Checker báo đúng cả 4 vi phạm (xem [README §4](README.md#4-kiểm-chứng-checker)).

Kèm theo là một kiểm tra tĩnh **CHK-NOIP** cho SR-01. Checker quét `services/` (trừ P0 và test) và `policies/`, tìm mọi biểu thức liên quan đến IP: `client.host`, `remote_addr`, `X-Forwarded-For`, `ipaddress`, `10.42.`, `cidr`, `input.source`… Kết quả: **0 vi phạm**. Có 2 dòng khớp mẫu nhưng không tham gia quyết định:
- gateway ghi IP client vào sự kiện log;
- một docstring khẳng định *không* tin header proxy.

## 2. Ma trận truy vết có bằng chứng (tóm tắt)

Cột D7 cho biết: số ca bị chặn / số ca tấn công trên kiến trúc mới, và số ca thành công / số ca tấn công trên P0. Đầy đủ (control, file, mã lý do) nằm ở [traceability.csv](traceability.csv).

| TR | Threat | SR | CR | Cơ chế | Test | D7 mới / P0 | Kết quả chính | Trạng thái |
|---|---|---|---|---|---|---|---|---|
| 01 | T-01 tin theo IP | SR-01 | CR-01 | M5 mTLS 1.3 | AT-01, CHK-NOIP | 4/4 · 2/3 | `no_client_certificate`, `tls_version_rejected`, `not_tls`, `signature_missing` | ✅ |
| 02 | T-02 SA/image khác | SR-02 | CR-03 | M4 attestation | AT-02 | 3/3 · — | `no_identity_issued` (SA default, ns rogue, sai digest) | ✅ |
| 03 | T-03 CA lạ | SR-04 | CR-02 | M5 path validation | AT-03 | 4/4 · — | `chain_untrusted` ở mTLS và RFC 9421 | ✅ |
| 04 | T-04 SVID hợp lệ, sai ID | SR-04, 08 | CR-02 | M5 exact ID + OPA | AT-04 | 3/3 · 1/1 | 403 `caller_not_permitted`; client cắt `spiffe_id_not_allowed` | ✅ |
| 05 | T-05 SVID hết hạn | SR-03, 04 | CR-04 | M4 TTL, M5 notAfter | AT-05 | 3/3 · 1/1 | `cert_expired`; Agent ngừng → không mở cổng | ✅ |
| 06 | T-06 phát lại token | SR-05 | CR-05, 06 | M6 + M7 PoP | AT-06 | 8/8 · 1/1 | `nonce_replay`, `signature_missing`, `jwt_sub_mismatch`, `signature_expired` | ✅ |
| 07 | T-07 proxy sửa request | SR-06 | CR-06, 07 | M7 + M8 | AT-07 | 4/4 · 1/1 | `content_digest_mismatch`, `signature_invalid`, `signature_incomplete` | ✅ |
| 08 | T-08 vượt quyền | SR-07, 08 | — | OPA | AT-08 | 9/9 · 1/1 | `caller_not_permitted`, `tenant_mismatch` + `policy_version` | ✅ |
| 09 | T-09 PDP chết | SR-07 | — | PEP fail-closed | AT-09 | 6/6 · — | `pdp_timeout`, `pdp_unavailable` | ✅ |
| 10 | T-10 forward token | SR-09 | CR-05 | M10 | AT-10 | 3/3 · — | `delegation_typ_invalid`, `token_required` | ✅ |
| 11 | T-10 leo quyền | SR-09 | CR-05, 08 | M9 RFC 8693 + cnf | AT-11 | 17/17 · — | `scope_exceeds_subject`, `delegation_cnf_mismatch`, `delegation_expired`… | ✅ |
| 12 | T-11 khóa quá rộng | SR-08, 10 | CR-09, 10 | M11 + Vault policy | AT-12 | 21/21 · 1/1 | Vault 403, PostgreSQL 42501 | ✅ |
| 13 | T-11/16 hoán đổi ciphertext | SR-10 | CR-09 | M11 AAD, M15 | AT-12b | (GĐ5) 22/22 | `dek_aead_auth_failed`, `vault_cipher_auth_failed` | ✅ |
| 14 | T-13 thu hồi | SR-12 | CR-04 | TTL + xóa entry | AT-13 | 2/2 · — | revocation-to-deny 298,2 s ≤ 300 s | ✅ |
| 15 | T-05/13 xoay vòng | SR-11 | CR-11 | M3/M4, M11 rotate | DRILL-ROT | drill 2/2 | 0/152 lỗi khi xoay; KEK v5→v6 rewrap 68/68 | ◐ chưa dưới tải k6 |
| 16 | T-12 secret tĩnh | SR-03 | CR-14 | M14, JWT auth | AT-14 | 9/9 · 4/4 | gitleaks 0 (repo, lịch sử, image, env) | ✅ |
| 17 | T-14 sửa audit | SR-13 | CR-12 | M12 | AT-AUD | (GĐ5) 9/9 | mọi kiểu sửa bị phát hiện | ✅ |
| 18 | T-14 không truy vết | SR-13 | CR-12 | log theo danh tính | D4/D5/D6 | — | một `trace_id` nối user → KEK | ✅ |
| 19 | T-15 IMDS | SR-15 | — | IMDSv2 hop 1 | AT-15 | 2/2 · (P0 cũng bị chặn) | `imds_unreachable`; IAM 404 | ✅ |
| 20 | T-16 snapshot EBS | SR-14, 10 | CR-09, 15 | barrier, envelope, KeyManager memory | CHK-EBS | — | không khóa CA/unseal trên đĩa | ✅ |
| 21 | T-17 lộ/giả CA | SR-14 | CR-03, 13, 15 | M1, M2, M13 | CHK-PKI | — | chain 4 tầng OK; `evil.lab` bị từ chối cấp | ✅ |
| 22 | T-01 lộ cổng | SR-01 | — | security group | CHK-SG | — | chỉ 22/tcp từ /32 | ✅ |
| 23 | T-12/13 creds DB | SR-03, 08 | CR-04, 14 | M14 | DB-CREDS | — | lease + `VALID UNTIL`, thu hồi cắt phiên | ✅ |
| 24 | SPIRE Server ngừng | SR-11 | CR-04, 11 | cache Agent, Root offline | SD-01…06 | drill 6/6 | mTLS không gián đoạn; pod mới chờ | ✅ |
| 25 | (O) T-18 federation | SR-16 | CR-16 | M16 | — | — | Track I không làm | ✗ |
| 26 | (O) T-19 SNDL | SR-17 | CR-17 | M17 hybrid KEM | PQ-01 | — | mặc định thương lượng `X25519MLKEM768` (đo ngoài cụm) | ◐ |

Tổng: **23 verified, 2 partial, 1 not_verified**. Trong D7, kiến trúc mới chặn **98/98** ca tấn công. Trên P0 có **12/15** ca tấn công thành công, đúng như dự đoán. Có **146/146** dòng khớp mong đợi.

## 3. Trạng thái yêu cầu an toàn

| SR | Mức | Trạng thái | Bằng chứng chính | Khoảng trống |
|---|---|---|---|---|
| SR-01 Danh tính thay vì vị trí | M | ✅ verified | AT-01 (4/4), CHK-NOIP 0 vi phạm, CHK-SG | — |
| SR-02 Ràng buộc service–instance | M | ✅ | AT-02 (3/3); D1: 35 instance trên 3 node, mỗi service đúng 1 SPIFFE ID | — |
| SR-03 Credential ngắn hạn | M | ✅ | AT-05, AT-14 (0 secret), TTL đo được: X.509 3610 s, JWT 300 s, token ủy quyền 120 s, lease DB 900 s (hiệu dụng ≤ token Vault 600 s) | — |
| SR-04 mTLS exact ID | M | ✅ | AT-03/04/05 | — |
| SR-05 PoP, chống phát lại | M | ✅ | AT-06 (8/8) | R-06 |
| SR-06 Danh tính qua proxy | M | ✅ | AT-07 (4/4) | R-07: không bí mật trên đoạn HTTP |
| SR-07 AuthN ≠ AuthZ, fail-closed | M | ✅ | AT-08 (9/9), AT-09 (6/6), `opa test` 38/38 | — |
| SR-08 Đặc quyền tối thiểu | M | ✅ | AT-04/08/12, DB-CREDS | — |
| SR-09 Ủy quyền tường minh | M | ✅ | AT-10 (3/3), AT-11 (17/17) | — |
| SR-10 Envelope gắn ngữ cảnh | M | ✅ | AT-12 (21/21), AT-12b (22/22), CHK-EBS | — |
| SR-11 Xoay vòng không gián đoạn | M | ◐ partial | 16 lần xoay SVID (D2); 0/152 lỗi lúc xoay (AT13-02); KEK rotate + rewrap; SPIRE Server ngừng | **Chưa chạy xoay vòng dưới tải k6 liên tục** như tiêu chí ghi |
| SR-12 Thu hồi có giới hạn | M | ✅ | AT-13: 298,2 s ≤ TTL 300 s | R-01: ở TTL vận hành 1 h |
| SR-13 Audit theo danh tính, chống sửa | M | ✅ | AT-AUD 9/9; chuỗi user → KEK | R-12 |
| SR-14 Trust anchor | M | ✅ | CHK-PKI, CHK-EBS | R-16, R-21 |
| SR-15 IMDS | M | ✅ | AT-15 | R-15 |
| SR-16 (O) Federation | O | ✗ not_verified | — | Track I không làm |
| SR-17 (O) Hybrid PQ | O | ◐ partial | D9 | Chưa đo trong cụm |

Kết luận phủ: **14/15 SR bắt buộc verified**. SR-11 verified một phần. Trong 2 SR tùy chọn: SR-17 kiểm một phần, SR-16 chưa làm. Ở mức CR: 14/17 verified, CR-11 partial (theo SR-11), CR-16 chưa kiểm, CR-17 partial.

## 4. So sánh định lượng P0 và kiến trúc service identity

| Chỉ số (đặc tả §15) | P0: API key + tin IP | Kiến trúc mới | Nguồn |
|---|---|---|---|
| Tấn công AT-01…15 thành công | 12/15 ca | **0/98** ca | D7 |
| Credential sai service / sai trust domain bị từ chối | — (không có khái niệm danh tính) | 100 % (AT-02, AT-03, AT-04) | D7, D3 |
| Authenticated-but-unauthorized bị từ chối | 0 % (report-svc tạo được payment) | 100 % (9/9), có `policy_version` | D4, D7 |
| Khuếch đại quyền qua ủy quyền thành công | không có ủy quyền (một key cho mọi thứ) | 0/17 | D5, D7 |
| Secret tĩnh trong env/image/repo | 2 secret (`API_KEY`, `DATABASE_URL`) dùng chung cho 3 pod | 0 cho 5 service | AT-14 |
| Blast radius khi lộ một credential | Lộ `API_KEY` = gọi được mọi API. Lộ `DATABASE_URL` = owner DB, đọc số thẻ rõ | Lộ X.509-SVID payment-svc (≤ 1 h) chỉ được quyền của payment-svc. Tạo thanh toán vẫn cần token ủy quyền gắn khóa order-svc. KEK không rời Vault | AT-12, AT-11 |
| Dữ liệu thanh toán ở DB | rõ | AES-256-GCM, DEK riêng mỗi bản ghi | AT-12b |
| Revocation-to-deny | không có cơ chế (đổi key thủ công cho mọi service) | 298,2 s ở TTL 5 phút; ≤ 1 h ở TTL vận hành | D7 AT-13 |
| Độ trễ e2e p50 (p99), ms | 1,25 (2,37) | mTLS 1,63 (2,81); mTLS + JWT + OPA 6,91 (10,54); đầy đủ + ủy quyền 17,76 (27,72) | D8 |
| Cold start Knative (trung vị) | 1,37 s | 5,87 s (chờ SVID ≈ 4,5 s) | D8 |
| Cấp SVID khi pod khởi động | — | p50 3,6 s (order-svc), ký chỉ 24 ms khi entry đã có | D2 |
| Gọi KMS | — | wrap 4,1 ms, unwrap 3,0 ms (trung vị) | D6 |
| Byte bắt tay TLS 1.3 mTLS | — (HTTP) | 3 536 B (X25519), 5 859 B (mặc định = X25519MLKEM768, +2 323 B) | D9 |

**Diễn giải.** Mọi khác biệt về an toàn ở bảng trên đều có test hai chiều: cùng một tấn công thành công trên P0 và bị chặn trên kiến trúc mới, kèm ca đối chứng hợp lệ để loại trừ lỗi môi trường.

Chi phí lớn nhất **không** nằm ở mật mã.
- mTLS khi giữ kết nối chỉ thêm +0,38 ms. Bắt tay ECDSA P-256 + kiểm exact ID thêm khoảng 0,9 ms.
- Chi phí lớn đến từ kiến trúc: PDP tách node (+5,3 ms một lượt OPA qua HTTPS) và token exchange mỗi thanh toán (11,2 ms ở sts, gồm ký ES256 qua Vault Transit). Token exchange phải làm mỗi lần vì `jti` chỉ dùng một lần.
- Với serverless, chi phí đáng kể nhất là cold start +4,5 s. Thời gian này do đường đăng ký entry theo `pod-uid` cộng chu kỳ đồng bộ 5 s của Agent, không phải do ký.

## 5. Giả định chưa được kiểm

| Giả định | Vì sao chưa kiểm / không kiểm được | Ảnh hưởng đến kết luận |
|---|---|---|
| A-LAB-2: kernel node, SPIRE Server, Vault không bị chiếm | Kiểm thử chạy với kẻ tấn công ở mức pod (`rogue`, service hợp lệ bị lạm dụng, proxy bị chiếm). Không mô phỏng root trên node | Kết luận chỉ đúng với kẻ tấn công trong mô hình T-01…T-15. §8 phân tích độ nhạy |
| A-LAB-1: laptop quản trị an toàn | Ngoài phạm vi | Root, unseal, SSH, IAM đều nằm ở đó (R-16) |
| A-AWS-1/3: hypervisor, security group do AWS thực thi đúng | Chỉ kiểm hành vi quan sát được (CHK-SG, IMDS) | — |
| A-AWS-4 / CR-04: đồng hồ đồng bộ, lệch ≤ 30 s | Có test leeway trong pytest (token, chữ ký). Chưa làm lệch đồng hồ một node thật | Đồng hồ node lệch làm sai cửa sổ `created`/`exp`. TTL vẫn giới hạn thiệt hại |
| CR-15: dưới ngưỡng 3/5 không khôi phục được | Tính chất an toàn thông tin của Shamir, không kiểm thử được bằng thực nghiệm. Chỉ kiểm phần chức năng (unseal 3/5 sau mỗi lần bật lab) | Dựa vào hiện thực của Vault |
| CR-14: CSPRNG | Chỉ kiểm bằng review code: `secrets`, `os.urandom`, `AESGCM.generate_key`, không có PRNG tự viết. Không có test thống kê | Phụ thuộc vào OS/OpenSSL |
| Hành vi dưới tải lớn / nhiều node | Benchmark ở 20 req/s, 3 node | Số đo tương đối giữa cấu hình có giá trị, số tuyệt đối thì không đại diện |
| Nhóm TLS thực tế trong cụm | Python 3.12 không báo nhóm, chưa pcap trong cụm | R-19 |

## 6. Rủi ro còn lại

Thang đánh giá: K = khả năng (Thấp/Trung bình/Cao) trong mô hình đe dọa đã nêu; Ả = ảnh hưởng.

| ID | Rủi ro | K | Ả | Liên quan | Giảm thiểu đã có | Đề xuất |
|---|---|---|---|---|---|---|
| R-01 | Cửa sổ thu hồi bằng TTL SVID: ở TTL vận hành 1 h, một SVID lộ dùng được tới notAfter. SPIFFE không có CRL/OCSP | TB | C | SR-12, I8 | Xoay ở 1/2 TTL (khóa thực sự sống khoảng 30 phút); token ủy quyền 2 phút vẫn là chốt chặn để tạo thanh toán | TTL ngắn hơn cho payment-svc; deny theo SPIFFE ID/serial ở OPA (thu hồi tức thì ở tầng policy) |
| R-02 | Node bị chiếm (root trên wk-01): đọc được SVID của mọi workload trên node đó trong thời hạn TTL | T–TB | C | SR-02, A-LAB-2 | Tách wk-01 (ứng dụng) khỏi wk-02 (Vault, sts, Keycloak, OPA) | `spire-server agent evict` + xóa entry; attest node mạnh hơn (TPM) |
| R-03 | SPIRE Server hoặc Vault bị chiếm: cấp SVID bất kỳ trong `nt2205.lab`; với Vault thì dùng mọi khóa Transit | T | Rất C | A-LAB-2 | Name constraints giới hạn ở `nt2205.lab`; Root ngoại tuyến để phát hành lại; Vault không giữ root token | Tách Vault PKI khỏi Transit; HSM cho CA SPIRE; dual control |
| R-04 | KeyManager `memory`: khóa JWT đổi mỗi lần Server khởi động lại, Vault dùng JWKS đã cache, nên từ chối đăng nhập (đã thấy 46 s một lần) | TB | TB (sẵn sàng) | SR-11 | Service tự thử lại; đo lặp lại 3 lần cho hở 0 s | KeyManager bền (disk mã hóa/KMS); giảm cache JWKS |
| R-05 | Python `ssl` không có callback kiểm trong lúc bắt tay: peer sai ID vẫn hoàn tất bắt tay rồi mới bị đóng. Phía client không nhận alert mang lý do | T | T | SR-04 | Không xử lý byte ứng dụng nào trước khi kiểm (test C-02/03/11) | pyOpenSSL `set_verify` callback, hoặc mesh/Envoy |
| R-06 | Cache nonce RFC 9421 nằm trong RAM từng replica: một request ký đã bắt được có thể phát lại **một lần** sang replica khác trong ≤ 90 s | T | T | SR-05 | Với thanh toán, `delegation_jti` UNIQUE trong PostgreSQL chặn trùng ở mọi replica; cửa sổ `created` ±30 s | Cache nonce dùng chung (Redis/DB) cho route không có jti |
| R-07 | Đoạn gateway → Kourier → activator → payment-svc là HTTP trong cụm: chữ ký bảo đảm toàn vẹn và nguồn gốc, không bảo đảm bí mật | TB | TB | SR-06 | Đường trực tiếp mTLS cho dữ liệu nhạy cảm; payload thanh toán mã hóa ở DB | Knative system-internal-tls hoặc mTLS hop-by-hop |
| R-08 | Proxy bị chiếm có thể chặn, trì hoãn (≤ 60 s) hoặc đổi thứ tự request | TB | T (sẵn sàng) | SR-06 | `expires` 60 s, nonce | — (bản chất của proxy) |
| R-09 | Endpoint quyết định của OPA gọi được từ mọi pod (lộ thông tin "X có được làm Y không"); khóa TLS của OPA nằm trong Secret release Helm | TB | T | SR-07 | `/v1/*` cần token; RBAC đọc Secret | NetworkPolicy ingress cho OPA; mount Secret `opa-tls` riêng |
| R-10 | Token Keycloak 5 phút không thu hồi được (không introspection); client ROPC `shop-cli` bật cho test tự động | TB | TB | SR-09 | Token ủy quyền 2 phút, aud đơn, cnf | Tắt ROPC; introspection hoặc token ngắn hơn |
| R-11 | Secret nền tảng còn tĩnh: mật khẩu Keycloak/DB Keycloak, `grafana-admin`, khóa TLS OPA/Keycloak/gateway/Vault (90 ngày) trong Secret K8s. Khóa CA k3s, khóa ký SA token và `encryption-config` nằm trên đĩa cp-01 | TB | C | SR-03, SR-14 | `secrets-encryption` của k3s; EBS mã hóa; 5 service ứng dụng không dùng Secret K8s | Vault Agent / cert-manager với pki_int TTL ngắn; KMS provider cho k3s |
| R-12 | Audit: superuser PostgreSQL xóa được bản ghi (sửa thì bị phát hiện, xóa thì không). Cắt đuôi sau điểm neo cuối (≤ 60 s / 100 bản ghi). Log cuối của pod bị xóa có thể mất. Vault audit chỉ ra stdout | TB | TB | SR-13 | Đối chiếu Vault audit, điểm neo ký | Điểm neo khi tắt; audit device thứ hai; WORM/transparency log |
| R-13 | Cold start có SVID +4,5 s (entry theo `pod-uid` + chu kỳ đồng bộ Agent) | C | T (sẵn sàng) | SR-02 | Readiness chặn traffic tới khi có SVID | `min-scale=1` cho payment-svc |
| R-14 | Một khóa X.509-SVID dùng cho cả TLS 1.3 và RFC 9421 (khóa đa giao thức) | T | T | CR-10 | Hai signature base có cấu trúc khác nhau (TLS 1.3 có tiền tố ngữ cảnh 64 byte) | Khóa ký riêng khi SPIRE hỗ trợ |
| R-15 | IMDS chỉ bị chặn ở tầng EC2 (hop limit 1). Chưa có NetworkPolicy egress chặn 169.254.169.254; pod `hostNetwork` (ns `spire-system`) tới được IMDS | T | T | SR-15 | Không có IAM instance profile; PSA baseline ở namespace ứng dụng | NetworkPolicy egress deny 169.254.169.254/32 |
| R-16 | Laptop là điểm đơn: Root trong SoftHSM2 (token phần mềm), PIN và passphrase mảnh unseal nằm trong file, credential IAM, khóa SSH | T | Rất C | SR-14, A-LAB-1 | Ngoài AWS; mảnh unseal mã hóa từng file | HSM/YubiKey thật; tách mảnh cho nhiều người; trình quản lý mật khẩu |
| R-17 | IP egress của Cloudflare WARP dùng chung: người dùng WARP khác tới được cổng 22 | T | T | — | Chỉ khóa Ed25519, không mật khẩu | EC2 Instance Connect Endpoint (đã viết sẵn) |
| R-18 | Chỉ một trust domain: I9 chỉ kiểm được ở dạng "CA lạ / trust domain khác bị từ chối". Chưa có federation | — | — | SR-16 | AT-03 | Track I |
| R-19 | PQC: xác thực vẫn là ECDSA. Hybrid KEM chỉ bảo vệ bí mật transport trước SNDL giữa hai đầu OpenSSL 3.5, và chưa quan sát trong cụm. Đoạn HTTP (R-07), Vault (Go), PostgreSQL chưa đo | TB (dài hạn) | C (bí mật dài hạn) | SR-17 | Mặc định image thương lượng `X25519MLKEM768` (D9); dữ liệu lưu trữ dùng AES-256 | pcap trong cụm; kiểm nhóm của Vault/PostgreSQL; ML-DSA khi SPIRE hỗ trợ |
| R-20 | sts, OPA, Vault chạy một replica: sự cố làm từ chối dịch vụ (fail-closed) | TB | TB (sẵn sàng) | SR-07 | Fail-closed là đúng thiết kế (AT-09) | HA cho PDP/STS/Vault |
| R-21 | Intermediate cũ (serial `3808B4FB…`, hạn tới 2027) có khóa đã hủy cùng storage Vault cũ; Root chưa phát hành CRL | T | T | SR-14 | Khóa đã hủy | Root phát hành CRL thu hồi serial cũ |
| R-22 | JWT-SVID `aud=vault` là bearer (Vault JWT auth không có PoP): JWT bị lộ trong 5 phút → token Vault 10 phút với quyền của service đó (payment-svc: unwrap DEK) | T | C | SR-05, SR-10 | JWT không bao giờ được log (guard trong mọi script); TTL 5 phút; lấy qua Workload API cục bộ | Vault cert auth bằng X.509-SVID (mTLS = PoP) thay JWT auth |

Rủi ro ưu tiên cao nhất trong mô hình đe dọa đã nêu là **R-01, R-11, R-22**. Ngoài mô hình là **R-02, R-03, R-16**, đều ở mức "rất cao" về ảnh hưởng và được bàn ở §8.

## 7. Đánh đổi

| Trục | Lựa chọn | Được | Mất | Số đo |
|---|---|---|---|---|
| An toàn ↔ độ trễ | mTLS + exact ID | Danh tính đầu-cuối ở transport | +0,38 ms (giữ kết nối), +1,30 ms (bắt tay mỗi request) | D8 |
| | PDP tách (OPA trên wk-02) | Một chỗ quyết định có version, log lý do | +5,3 ms mỗi request | D8 |
| | Token exchange mỗi thanh toán (jti một lần) | Không khuếch đại quyền, chống phát lại | +11,2 ms ở sts | D8 |
| TTL ↔ tải/khả dụng | X.509-SVID 1 h, xoay ở 1/2 | Chịu được Server ngừng khoảng 30 phút | Cửa sổ thu hồi ≤ 1 h (R-01) | D2, AT-13 |
| Fail-closed ↔ khả dụng | PEP deny khi OPA lỗi | Không bao giờ mặc định cho phép | OPA chết = 100 % từ chối | AT-09 |
| Ràng buộc instance ↔ cold start | Entry theo `pod-uid` + digest image | Pod sai image không có danh tính | +4,5 s cold start | D8 |
| Khóa trên đĩa ↔ khả dụng | SPIRE KeyManager `memory` | Snapshot EBS không chứa khóa CA | Khóa JWT đổi khi restart (R-04) | CHK-EBS, SD-06 |
| Kiểm soát ↔ vận hành | Unseal Shamir 3/5 thủ công, Root ngoại tuyến | Khóa gốc ngoài AWS | Phải unseal sau mỗi lần bật lab; ký Intermediate bằng tay | GĐ1 |
| Tự host ↔ managed | Không dùng KMS/IAM của AWS | Quan sát và kiểm thử được mọi khóa và chính sách | Tự vận hành Vault/SPIRE/OPA; nhiều thành phần hơn | — |
| Minh bạch ↔ đầy đủ tính năng | trustkit Python thay service mesh | Logic exact ID, PoP lộ rõ, có test | Không có callback trong lúc bắt tay (R-05); mỗi ngôn ngữ một thư viện | GĐ3 |
| Tương thích ↔ ràng buộc | Transit `derived` thay `associated_data` | `rewrap` chạy được, vẫn gắn ngữ cảnh | Phụ thuộc HKDF context của Vault | GĐ5 §3.3 |
| Bí mật dài hạn ↔ băng thông | Hybrid KEM mặc định | Chống SNDL cho kênh S2S | +2,3 KB/bắt tay (+66 %), +0,18…0,44 ms CPU; ClientHello 1 456 B (2 key share) | D9 |
| Bảo trì | Policy Rego có `policy_version`, registry một nguồn | Thay quyền không đổi code; audit biết policy nào | Phải đồng bộ registry ↔ ClusterSPIFFEID ↔ Vault role ↔ OPA | — |

## 8. Độ nhạy khi thay đổi giả định / mô hình đe dọa thay thế

| Kẻ tấn công / môi trường | Điều gì còn đúng | Điều gì không còn đúng | Phải đổi gì |
|---|---|---|---|
| **Pod trong cụm** (mô hình chính) | Mọi SR-01…15 (theo §3) | — | — |
| **Root trên wk-01** (vi phạm A-LAB-2) | Không lấy được khóa của wk-02 (Vault, sts-signing, Keycloak), Root, KEK | Lấy được SVID order/payment/report/gateway trong TTL. Gateway kết thúc TLS của client trên wk-01, nên đọc được token người dùng (5 phút), tức có thể tự đổi token ủy quyền như order-svc. payment-svc có role Vault, nên unwrap được DEK trong thời gian chiếm | Coi node là ranh giới thiệt hại: evict agent, xóa entry, xoay KEK + rewrap, rotate token Keycloak. Đặt gateway và payment-svc khác node; attest TPM |
| **SPIRE Server bị chiếm** | Không ký ngoài `nt2205.lab` (name constraints); Root vẫn an toàn | Mọi SVID trong trust domain | Phát hành Intermediate mới từ Root, đổi bundle; Vault cert auth sẽ vẫn phụ thuộc CA đó |
| **Vault bị chiếm (đang unseal)** | Root ngoại tuyến | KEK, sts-signing, khả năng ký CA SPIRE, credential DB | Nghiêm trọng nhất trong AWS: xoay mọi khóa, Intermediate mới. Tách PKI và Transit ra hai cụm Vault giảm thiệt hại |
| **Tài khoản AWS / snapshot EBS** | Storage Vault (barrier, sealed), khóa CA SPIRE (RAM), Root, unseal | Đĩa cp-01 có khóa CA k3s, khóa ký SA token và `encryption-config` (R-11), nên đọc được Secret K8s và **có thể giả projected SA token**. Mà `k8s_psat` lại dựa trên SA token: niềm tin node attestation quy về khóa của k3s trên một ổ EBS | KMS provider cho mã hóa Secret; khóa SA trong HSM; hoặc thêm `aws_iid` làm yếu tố thứ hai (đổi lại tin AWS) |
| **Laptop quản trị bị chiếm** | — | Toàn bộ trust domain | HSM thật, tách nhiệm vụ (dual control) |
| **Kẻ tấn công lượng tử (tương lai)** | Dữ liệu lưu trữ AES-256 (Grover còn khoảng 128 bit). Transport S2S nếu đã thương lượng `X25519MLKEM768` | ECDSA của mọi SVID, token, Root; ECDH thuần ở các đoạn chưa hybrid | ML-DSA cho PKI khi SPIRE/Vault hỗ trợ; ép `Groups` hybrid ở mọi đầu cuối |
| **Đồng hồ node bị đẩy lệch** | TTL vẫn giới hạn | Cửa sổ `created`/`exp` có thể dài thêm tới mức leeway (30 s; 5 s với token ủy quyền) | Giám sát chrony; leeway nhỏ |
| **Thay `k8s_psat` bằng `aws_iid`** | Danh tính workload vẫn qua attestation k8s | Danh tính node phụ thuộc AWS; lộ IID (T-15) thành mạo danh node | Giữ IMDSv2 hop 1 (AT-15 càng quan trọng) |
| **Triển khai khác: AWS Lambda (P2)** | Invariant I3–I7, I10 giữ được với execution role + STS | Không có Workload API/SPIFFE gốc; danh tính là IAM role (cấp account) | Ánh xạ role ↔ SPIFFE ID; ủy quyền vẫn cần STS riêng |
| **Service mesh (Istio)** | mTLS + exact ID + xoay vòng tự động | Logic kiểm nằm trong sidecar (khó kiểm thử ở mức mã); mất PoP lớp ứng dụng qua proxy nếu không thêm RFC 9421 | AuthorizationPolicy theo principal; vẫn cần OPA/STS |

## 9. Giới hạn của kiểm thử và nguy cơ tự tin giả

- **Phủ theo mô hình đe dọa, không phủ hết code.** 146 ca D7 + 225 pytest + 38 `opa test` phủ mọi mối đe dọa T-01…T-17. Chúng không chứng minh trustkit không có lỗi khác: chưa fuzz parser chữ ký (http-sf), chưa kiểm side-channel (timing của so sánh chuỗi, ECDSA trong OpenSSL).
- **Ca "đối chứng" là bắt buộc.** Mỗi nhóm tấn công có ca hợp lệ đi cùng đường. Nhờ vậy, một lần từ chối không thể là do môi trường hỏng. GĐ6 lần chạy 1 đã cho thấy vì sao: 10 ca trượt vì payment-svc ở 0 pod, không phải vì biện pháp bảo vệ (GĐ6 §7).
- **PASS = đúng mã lý do.** Bị chặn sai lý do (ví dụ timeout thay vì `cert_expired`) vẫn tính FAIL. Điều này tránh trường hợp "bị chặn vì lý do khác".
- **Một lần chạy chính.** D7 là một lần chạy (`20261215T034627Z`). Các diễn tập có lặp lại (AT-13 hai lần: 298,2 s và 298,8 s; SD-06 ba lần), nhưng chưa có thống kê nhiều lần cho mọi ca.
- **Môi trường lab.** 3 node, 20 req/s, một AZ. Kết quả về độ trễ là tương đối.
- **Track J đo ngoài cụm** (Docker trên laptop, cùng image và cùng code). Nhóm thương lượng trong cụm là **suy luận** từ cùng libssl và cùng cấu hình, chưa quan sát trực tiếp.

## 10. Hướng cải tiến (theo thứ tự lợi ích / công sức)

1. NetworkPolicy: egress chặn IMDS (R-15), ingress cho OPA (R-09). Công sức nhỏ.
2. Thu hồi tức thì ở tầng policy: OPA deny theo SPIFFE ID/serial (R-01).
3. Vault cert auth bằng X.509-SVID thay JWT auth (R-22).
4. Chạy lại SR-11 dưới tải k6, có xoay SVID + rotate KEK trong lúc tải, để đóng `partial`.
5. pcap trong cụm để xác nhận `X25519MLKEM768` cho S2S, Vault, PostgreSQL (R-19); ép `Groups` hybrid trong trustkit.
6. Cache nonce dùng chung (R-06); điểm neo audit khi tắt pod (R-12).
7. Track I (federation `partner.lab`) để đóng SR-16.
8. KMS provider cho k3s, khóa ký SA token ngoài đĩa (R-11).

## 11. Kết luận có phạm vi

> **Với giả định** kernel của các node, SPIRE Server, Vault, Keycloak và laptop quản trị không bị chiếm, AWS cách ly đúng và đồng hồ node đồng bộ (A-AWS-1…4, A-LAB-1…2); **trong mô hình đe dọa** gồm kẻ tấn công điều khiển pod trong cụm, service hợp lệ bị lạm dụng, proxy/gateway bị chiếm, kẻ đọc được repo/image/snapshot EBS và token bị đánh cắp (T-01…T-17);
> **các test** AT-01…AT-15, AT-12b, AT-AUD, SD-01…06 và các kiểm tra CHK-NOIP, CHK-SG, CHK-PKI, CHK-EBS, DB-CREDS (146/146 dòng D7 khớp mong đợi, 98/98 ca tấn công bị chặn, cùng các tấn công đó thành công 12/15 trên baseline P0)
> **hỗ trợ** SR-01…SR-10 và SR-12…SR-15. SR-11 được hỗ trợ **một phần** (xoay vòng không gián đoạn ở tải thấp, chưa kiểm dưới tải k6).
> SR-16 (federation) **chưa kiểm chứng**. SR-17 chỉ được hỗ trợ ở mức: *trustkit trong image service mặc định thương lượng `X25519MLKEM768` cho trao đổi khóa TLS 1.3*. Tính chất hậu lượng tử **không** áp dụng cho xác thực (ECDSA P-256/P-384) hay cho chuỗi PKI.

Kết luận này không nói hệ thống "an toàn" ngoài mô hình trên. Cụ thể, nó không nói gì về kẻ tấn công có root trên node, chiếm SPIRE Server/Vault, hoặc có máy tính lượng tử đủ mạnh vào thời điểm phiên đang diễn ra (§8).
