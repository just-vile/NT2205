# GĐ8 — Đóng gói: kịch bản demo (báo cáo tiến độ)

Ngày thực hiện: 15/12/2026 (kế hoạch: 01/02 – 05/02/2027). Trạng thái: **phần kịch bản demo đã hoàn thành và chạy thử trên cụm thật**. Runbook vận hành đã viết ([runbook.md](runbook.md)). Các việc còn lại của GĐ8 (video, slide, dựng lại từ máy sạch, `terraform destroy`) liệt kê ở §6.

Sản phẩm của đợt này:
- kịch bản demo khoảng 15 phút, gồm 11 cảnh; mỗi cảnh gắn với invariant, track và ca AT;
- script chạy từng cảnh trên cụm. Script dùng đúng công cụ của bộ kiểm thử GĐ3–GĐ6 nên kết quả trùng với D7;
- preflight trước buổi demo;
- phương án dự phòng không cần cụm;
- bản ghi của một lần chạy tổng duyệt.

## 1. Sản phẩm đầu ra

| Sản phẩm | Vị trí | Trạng thái |
|---|---|---|
| **Kịch bản demo**: dòng thời gian, lệnh, điều cần chỉ ra, câu dẫn, dự phòng, câu hỏi hội đồng | [demo-script.md](demo-script.md) | ✅ |
| **Demo bằng lệnh trực tiếp** (kubectl/openssl/curl/jq/psql/vault, không qua `make gd8-*`), đã chạy thử 17/12/2026 | [demo-manual.md](demo-manual.md) | ✅ |
| **Hướng dẫn thao tác buổi demo**: cửa sổ cần mở, lệnh ở từng cửa sổ, file cần chiếu, checklist | [huong-dan-demo.md](huong-dan-demo.md) | ✅ |
| **Hướng dẫn quay clip** 5 kịch bản (cảnh 3, 5, 7, 8, 9), gõ lệnh trực tiếp kèm lời giảng; hàm rút gọn [scripts/gd8/clip.sh](../../scripts/gd8/clip.sh) | [huong-dan-quay-clip.md](huong-dan-quay-clip.md) | ✅ chạy trên cụm thật 30/12/2026, kết quả và giải thích: [ket-qua-clip.md](ket-qua-clip.md) |
| Script điều khiển trên laptop | [scripts/gd8.sh](../../scripts/gd8.sh) (`make gd8-preflight / gd8-scene N= / gd8-demo / gd8-offline / gd8-grafana / gd8-clean`) | ✅ |
| Các cảnh chạy trên cp-01 | [scripts/gd8/remote.sh](../../scripts/gd8/remote.sh), định dạng kết quả [scripts/gd8/fmt.py](../../scripts/gd8/fmt.py) | ✅ cảnh 1–8, 10 |
| Cảnh 9 (thu hồi AT-13 + xoay KEK) | dùng lại [scripts/gd6/remote.sh](../../scripts/gd6/remote.sh) `at13` và [scripts/gd5.sh](../../scripts/gd5.sh) `rotate-kek` | ✅ |
| Cảnh 11 (tổng kết định lượng) và dự phòng từng cảnh khi không có cụm | [scripts/gd8/offline.py](../../scripts/gd8/offline.py) | ✅ chỉ đọc `evidence/` và `docs/GD7/` |
| Bản ghi tổng duyệt | `evidence/demo-<TS>/scene*.txt`, `timings.txt`, `evidence/raw/` | ✅ §3 |
| **Runbook vận hành**: onboard service, xoay credential, xử lý lộ identity, khôi phục SPIRE/Vault/OPA; mỗi thủ tục ghi ✅ đã diễn tập / ⚠ chưa diễn tập | [runbook.md](runbook.md) | ✅ |
| Video, slide, dựng lại từ máy sạch, `terraform destroy` | — | ☐ chưa làm (§6) |

## 2. Phương pháp

### 2.1 Mỗi cảnh là một lát cắt của bộ kiểm thử đã có
Script demo không tự viết lại tấn công. Mỗi bước gọi đúng công cụ và tham số mà các suite GĐ3–GĐ6 đã dùng để sinh `evidence/D3…D7`:

| Công cụ | Dùng ở cảnh |
|---|---|
| `scripts/gd3/attack.py` (TLS, RFC 9421) | 3, 4, 5 |
| `scripts/gd4/probe.py` (Keycloak, PEP, sts) | 4, 6, 7 |
| `scripts/gd5/probe5.py` (Vault, DB) | 8 |
| `scripts/gd5/loki_dump.py` + `gd5.sh audit` | 10 |
| `scripts/gd6/remote.sh at13` | 9 |
| `gd5.sh rotate-kek` | 9 |

Nhờ vậy, khi một bước trên màn hình khác với D7, đó là thay đổi thật của hệ thống chứ không phải khác biệt giữa script demo và script kiểm thử.

### 2.2 Mỗi bước in mong đợi và so sánh với thực tế
`fmt.py res` so mã HTTP (regex) và lý do (tiền tố hoặc chuỗi con) với mong đợi, rồi in ✔ hoặc ✘.

Với tấn công TLS, lý do phía client chỉ là "server cắt kết nối". Vì vậy script đọc thêm sự kiện `authn` của payment-svc trong cửa sổ thời gian của bước đó và kiểm **lý do phía server** (`no_client_certificate`, `chain_untrusted`, `tls_version_rejected`).

### 2.3 Thứ tự cảnh
Thứ tự chạy là 1…8, 10, 9, 11, không theo số. Có hai lý do:
- cảnh 9 thu hồi danh tính payment-svc trong khoảng ½ TTL tới hết TTL, nên mọi cảnh gọi payment-svc phải chạy xong trước;
- cảnh 10 cần `trace_id` của đơn hàng ở cảnh 7.

Thời gian chờ của cảnh 9 được dùng để trình bày cảnh 11; cảnh 11 không cần cụm.

### 2.4 An toàn khi chạy trước hội đồng
- **Không in bí mật.**
  - Token chỉ nằm trong biến shell và đi vào pod qua stdin. `fmt.py` bỏ mọi khóa `_*`.
  - API key của P0 chỉ đi qua env của `kubectl exec`.
  - Mỗi bản ghi cảnh được `jwt_guard` kiểm (JWT, token `hvs.`, khóa riêng PEM). Nếu phát hiện, file bị xóa và script dừng.
- **Luôn khôi phục trạng thái.**
  - Cảnh 6 có trap scale OPA về 1 khi bị Ctrl+C.
  - Cảnh 9 dùng trap của AT-13 để khôi phục ClusterSPIFFEID và gỡ TTL diễn tập.
  - Cảnh 2 trả order-svc về số replica ban đầu.
  - Preflight kiểm cả ba điều này.

## 3. Kết quả chạy thử

Chạy từng cảnh trong lúc phát triển, rồi tổng duyệt toàn bộ bằng `GD8_NOPAUSE=1 make gd8-demo`. Mọi bước đều ra kết quả khớp D7 của GĐ6. Số liệu dưới đây lấy từ lần tổng duyệt, trừ chỗ ghi khác:

| Cảnh | Kết quả chính quan sát được |
|---|---|
| 1 | Chain 3 chứng chỉ từ Workload API (leaf P-256, CA SPIRE 24 giờ, Intermediate Vault P-256 có `nameConstraints URI:nt2205.lab`). `openssl verify` về Root P-384 trả **OK**; bỏ Intermediate thì báo lỗi 20. Selector của payment-svc gồm ns + sa + digest image |
| 2 | Scale order-svc 1 → 3: 3 pod Ready sau **3,5–5,6 s**, 3 IP và 3 serial khác nhau, cùng SPIFFE ID, `id_match=true`. Lần chạy riêng, khi payment-svc đang 0 pod: request đầu tiên HTTP 200 sau **9,0 s** (có cấp SVID; GĐ6 đo trung vị 5,87 s). Trong lần tổng duyệt, payment-svc còn 1 pod nên script in số đo GĐ6 kèm `svid_issued` của pod (27 lần thử, proc→SVID 7,1 s) |
| 3 | P0: pod rogue + key dùng chung → **201**. Kiến trúc mới: `no_client_certificate`; CA tự dựng mang ID order-svc → `chain_untrusted` (lý do phía server) |
| 4 | AT-04 `403 caller_not_permitted`, policy_version 1.0.0. Client đòi ID payment-svc gặp gateway → `spiffe_id_not_allowed`. evil.lab → `chain_untrusted`. TLS 1.2 → `tls_version_rejected` |
| 5 | Đối chứng `403 token_required`; phát lại `nonce_replay`; sửa body `content_digest_mismatch`; sửa body + digest `signature_invalid`; sửa X-User `signature_invalid`; chỉ bearer `signature_missing`; khóa khác `signature_invalid` |
| 6 | AT-08 ×2 `403 caller_not_permitted`, log `authz` có caller, action, policy_version, pdp_ms. AT-09: OPA 0 pod → `403 pdp_timeout`; khôi phục → `201` |
| 7 | Token Keycloak (aud order-svc, TTL 300 s) → token ủy quyền: `sub` alice, `act.sub` order-svc, `aud` payment-svc, `scope payments:create`, TTL 120 s, `cnf x5t#S256`. AT-10 `delegation_typ_invalid`; AT-11 `scope_exceeds_subject`, `exchange_target_not_allowed`, `delegation_actor_mismatch`; luồng dương `201` |
| 8 | AT-12: decrypt `403 permission denied`; role payment-svc `invalid subject (sub) claim`; JWT tự ký `failed to verify id token signature`; SELECT payments `42501`. Đối chứng: user DB động, lease 900 s, TLS. AT-14: 3 pod P0 dùng `p0-env`, 5 service mới 0 secret (ngoại lệ: chứng chỉ TLS biên của gateway) |
| 10 | 14 sự kiện của một đơn hàng theo `trace_id`: gateway → order-svc → sts → payment-svc (`key_use payments-kek`, `db_user`). Chuỗi băm (cửa sổ 60 phút): 11/11 chuỗi hợp lệ, 50/50 điểm neo khớp 50 lần ký Transit, **9/9** kiểu sửa/xóa/chèn/cắt đuôi bị phát hiện |
| 9 | TTL 2 phút: SVID mới cho pod đang chạy sau **7,7 s**; xoay ở **0,50 TTL**, 0 lỗi; Workload API từ chối sau **4,3 s**; mTLS `cert_expired` sau **118,5 s** (≤ TTL 120 s); phục hồi sau **3,7 s**. Lần chạy riêng trước đó: 4,1 / 118,3 / 3,5 s. Xoay KEK v7 → v8: 18/18 bước đạt (lần chạy riêng: v6 → v7, 85 s) |
| 11 | P0 12/15 ca thành công; mới chặn 98/98; truy vết 23 verified / 2 partial / 1 not_verified; p50 1,25 → 17,76 ms; X25519MLKEM768 +2,3 KB |

Bản ghi tổng duyệt nằm ở [evidence/demo-20261215T075153Z/](evidence/demo-20261215T075153Z/):
- 11 file cảnh;
- **0 bước ✘**;
- preflight 17/17 ✔ ([evidence/preflight-20261215T075145Z.txt](evidence/preflight-20261215T075145Z.txt));
- raw của AT-13, xoay KEK và audit trong [evidence/raw/](evidence/raw/), đã kiểm không có JWT, token Vault hay khóa riêng.

### 3.1 Thời lượng tổng duyệt ([timings.txt](evidence/demo-20261215T075153Z/timings.txt))

| Cảnh | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 10 | 9 | 11 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Script chạy (s) | 7 | 14 | 11 | 11 | 12 | 47 | 13 | 11 | 30 | 292 | 0 |

Tổng thời gian script chạy khoảng 7,5 phút, trong đó cảnh 9 chiếm gần 5 phút (TTL 2 phút cùng xoay KEK).

Phần còn lại của 15 phút là lời dẫn và phần chỉ trên màn hình ([demo-script.md](demo-script.md) §1). Cảnh 9 chạy nền ở terminal A trong lúc trình bày cảnh 11.

## 4. Lỗi tìm thấy và sửa trong GĐ8

| Lỗi | Nguyên nhân | Sửa |
|---|---|---|
| Cảnh 3: P0 trả **422** thay vì 201 | payment-svc của P0 kiểm `order_id` phải tồn tại, mà script dùng `o-demo` giả | Tạo đơn hàng P0 hợp lệ trước (giống P0-00 của GĐ6) rồi mới tấn công |
| Một số dòng log không in ra | Python trong `python3 -c '…'` dùng `d.get(\"x\")` bên trong f-string. Trên Python 3.12, `\"` là ký tự tiếp dòng nên gây lỗi cú pháp, và lỗi bị `2>/dev/null` che mất | Chuyển sang `fmt.py log` / `fmt.py dbuser`; đoạn Python dài viết bằng heredoc |
| Cảnh 10: `gd5.sh audit` lỗi (kubectl `--raw` tới Loki thất bại) | Cửa sổ mặc định bắt đầu từ lúc pod nt2205 cũ nhất khởi động (khoảng 24 giờ trước), nên truy vấn Loki quá nặng | Demo đặt `AUDIT_SINCE` = 60 phút trước. `audit_check.py` đã hỗ trợ chuỗi bắt đầu trước cửa sổ (kiểm từ bản ghi đầu tiên, `partial`). payment-svc vừa cold start nên vẫn có chuỗi đủ genesis để thử sửa |
| Cảnh 8: bảng AT-14 ban đầu liệt kê Secret của Keycloak | Kiểm kê theo namespace nên gộp cả thành phần nền tảng | Kiểm kê theo pod của 5 service ứng dụng và P0, giống báo cáo GĐ5. Secret nền tảng ghi riêng là rủi ro R-11 |
| Kết quả TLS chỉ hiện `lý do=tls` | Client chỉ thấy server cắt kết nối | Đọc thêm lý do phía server từ sự kiện `authn`; hiện cả `client_check` (peer thực tế) khi client tự từ chối |

## 5. Sai khác so với kế hoạch và lý do

| Kế hoạch | Thực hiện | Lý do |
|---|---|---|
| Thứ tự demo: … AT-04/06/08/12 → thu hồi AT-13 → ma trận | Tách thành cảnh 4, 5, 6, 8; cảnh 10 trước cảnh 9 | §2.3 |
| Thu hồi với TTL diễn tập 5 phút | Mặc định 2 phút (`GD8_REVOKE_TTL=5m` để giống GĐ6) | Vừa thời lượng buổi demo; vẫn đo được revocation-to-deny ≤ TTL |
| "Đồng hồ revocation-to-deny hiện trên dashboard" | Số đo được in ở terminal (từ monitor mTLS mỗi giây); dashboard Grafana GĐ5 không có panel AT-13 | Dashboard GĐ5 dành cho khóa/secret/audit. Biểu đồ dòng thời gian AT-13 của GĐ6 (`at13-timeline-*.png`) dùng thay |
| "Mở dashboard Grafana để thấy lý do từ chối theo SPIFFE ID" | Lý do từ chối được in ngay sau từng bước, lấy từ log `authn`/`authz` của service; Grafana chiếu ở terminal B | Hội đồng thấy ngay quan hệ tấn công → lý do, không phải chuyển màn hình |
| Track I | Không demo, chỉ trả lời ở phần câu hỏi | GĐ7: không làm (TR-25 not_verified) |

## 6. Việc còn lại của GĐ8 (cần làm tay)

| Việc | Ghi chú |
|---|---|
| ☑ Runbook ([runbook.md](runbook.md)) | Xong. Các thủ tục ⚠ (gia hạn chứng chỉ server trước 14/03/2027, phát hành lại Intermediate, xoay `sts-signing`, ban Agent, xóa role Vault) chưa diễn tập. `make rotate-kek` retire ngay cả khi rewrap trượt (runbook §3.2) |
| ☐ Quay video 10–15 phút theo [demo-script.md](demo-script.md) | Ghi màn hình hai terminal; chạy `make gd8-preflight` ngay trước khi quay |
| ☐ Slide bảo vệ | Lấy số từ cảnh 11 và [docs/GD7/report.md](../GD7/report.md) |
| ☐ Dựng lại từ máy sạch | Kế hoạch ghi `make up && make test`. Repo không có target `up`; tương đương là `make rebuild` rồi `make test` cùng các target `gdN-deploy` |
| ☐ Xác nhận hình thức bảo vệ (trực tiếp hay video) và hạn nộp | Câu hỏi mở của kế hoạch |
| ☐ Sau buổi bảo vệ: snapshot, `terraform destroy`, xóa EBS | Kế hoạch GĐ8 |

## 7. Rủi ro khi demo

| Rủi ro | Giảm thiểu |
|---|---|
| Knative chưa scale về 0 nên không thấy cold start ở cảnh 2 | Chạy `make gd8-scene N=2 ARGS=cold` trước giờ demo, hoặc trích số GĐ6 |
| SVID xoay đúng lúc đổi token ủy quyền (`delegation_cnf_mismatch`) | Hiếm. Hiện tượng này là đúng thiết kế (cnf gắn với SVID); chạy lại bước đó |
| Mạng hoặc SSH chập chờn | `make gd8-offline [N=k]` cho mọi cảnh; video quay trước |
| Lab bị tắt hoặc Vault sealed | `make lab-up && make unseal && make gd8-preflight` (khoảng 5 phút) |

## 8. Cách chạy lại

```bash
make lab-up && make unseal
make gd8-preflight                       # 17 kiểm tra
make gd8-grafana                         # terminal B, giữ mở
make gd8-scene N=1                       # … lần lượt 1–8, 10, 9, 11 theo demo-script.md
GD8_NOPAUSE=1 make gd8-demo              # tổng duyệt toàn bộ → docs/GD8/evidence/demo-<TS>/
make gd8-offline                         # không cần cụm: tổng kết (cảnh 11)
make gd8-offline N=5                     # không cần cụm: ca đã ghi của cảnh 5
make gd8-clean                           # dọn pod demo
```
