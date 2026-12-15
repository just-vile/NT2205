# GĐ7 — Đánh giá (Pha 10): báo cáo hoàn thành

Ngày thực hiện: 15/12/2026 (kế hoạch: 25/01 – 31/01/2027). Trạng thái: **hoàn thành**. Các sản phẩm của giai đoạn:
- ma trận truy vết Threat → SR → CR → Mechanism → Control → Test → Evidence, có bằng chứng và được **kiểm tự động**;
- phân tích rủi ro còn lại, đánh đổi và độ nhạy khi đổi giả định;
- báo cáo cuối theo 12 mục của guideline.

Thêm phần tùy chọn: Track J ở dạng rút gọn (đo cục bộ). Track I không làm.

## 1. Sản phẩm đầu ra

| Sản phẩm (theo kế hoạch) | Vị trí | Trạng thái |
|---|---|---|
| **Ma trận Threat → SR → CR → Mechanism → Control → Test → Evidence**; đánh dấu từng SR là verified / partial / not verified | [traceability.csv](traceability.csv) (26 dòng), [sr-status.csv](sr-status.csv) (17 SR) | ✅ 23 dòng verified, 2 partial, 1 not_verified. **14/15 SR bắt buộc verified**, SR-11 partial; SR-16 not verified, SR-17 partial |
| Ma trận **có bằng chứng** (không viết tay suông) | [scripts/gd7/build.py](../../scripts/gd7/build.py) `trace` (`make gd7-trace`) → [evidence/trace-check.txt](evidence/trace-check.txt) | ✅ 0 vi phạm. Đếm lại D7 cho từng dòng, kiểm mọi file bằng chứng, kiểm phủ, suy trạng thái SR; đã kiểm thử đột biến (§4) |
| **Phân tích rủi ro còn lại**, đánh đổi hiệu năng/bảo mật, **độ nhạy khi đổi giả định** (ví dụ chiếm node) | [10-evaluation.md](10-evaluation.md) §5–§9 | ✅ 22 rủi ro có khả năng/ảnh hưởng/đề xuất; 13 trục đánh đổi có số đo; 11 mô hình đe dọa thay thế |
| **Báo cáo cuối theo cấu trúc mục 6 của guideline** (12 mục + phụ lục) | [report.md](report.md) | ✅ |
| A10 Evaluation (`docs/10-evaluation.md` trong kế hoạch) | [10-evaluation.md](10-evaluation.md) | ✅ đặt trong `docs/GD7/` theo yêu cầu "nơi ghi tài liệu: GD7" |
| Thêm: corpus **D1 Service Ontology** (chưa có ở GĐ2–GĐ6) | [evidence/D1_service_ontology.csv](../../evidence/D1_service_ontology.csv) (`make gd7-d1`) | ✅ 35 instance, suy từ D2 |
| Thêm: **CHK-NOIP**, kiểm tĩnh cho SR-01 ("grep policy/code không có điều kiện IP") | trong `build.py trace` | ✅ 0 vi phạm |
| Tùy chọn: **Track J** (X25519MLKEM768: kích thước và thời gian bắt tay) | [scripts/gd7/pqc.py](../../scripts/gd7/pqc.py) (`make gd7-pqc gd7-d9`) → [evidence/D9_pqc.csv](../../evidence/D9_pqc.csv), [evidence/pqc-summary.txt](evidence/pqc-summary.txt) | ◐ rút gọn: đo trong image service bằng Docker cục bộ, không trong cụm (§3) |
| Tùy chọn: Track I (trust domain thứ hai `partner.lab`) | — | ✗ không làm (SR-16 not verified, ghi ở rủi ro R-18) |

## 2. Ma trận truy vết

### 2.1 Cấu trúc
Phần lõi kế thừa khung 24 dòng của GĐ0 ([docs/GD0/traceability.csv](../GD0/traceability.csv), giữ nguyên làm mốc), rồi hoàn thiện như sau.
- Cập nhật trạng thái theo kết quả GĐ3–GĐ6. Mọi dòng còn `planned`/`partial`/`done` ở GĐ0 đều đã có kết quả.
- Thêm 2 dòng còn thiếu:
  - TR-23: credential DB động bị lộ / dùng sau thu hồi;
  - TR-24: SPIRE Server ngừng (resilience, I8).
- Đổi số hai dòng tùy chọn thành TR-25 (federation) và TR-26 (PQ).
- Thêm các cột:
  - `d7_cases`: bộ chọn dòng D7;
  - `evidence_files`: đường dẫn kiểm được;
  - `residual_risk`: mã R-xx trong 10-evaluation §6;
  - 7 cột do checker tự điền: `d7_attacks_new`, `d7_blocked_new`, `d7_p0_attacks`, `d7_p0_succeeded`, `d7_controls`, `d7_fail`, `evidence_check`.

### 2.2 Quy tắc trạng thái (checker thực thi)
- `verified` ⇒ các điều kiện sau đều phải đúng:
  - mọi file bằng chứng tồn tại;
  - mọi dòng D7 được chọn là PASS;
  - kiến trúc mới chặn đủ mọi ca tấn công.
- Trạng thái SR = trạng thái **thấp nhất** trong các dòng trích SR đó ("mắt xích yếu nhất"). Cột `rows` của `sr-status.csv` phải khớp đúng tập dòng trích SR.
- SR không `verified` phải ghi `gap`.
- Phủ: T-01…T-19, SR-01…17, CR-01…17, M1…M17, I1…I10 đều phải có ít nhất một dòng.

### 2.3 Kết quả ([evidence/trace-check.txt](evidence/trace-check.txt))

| | verified | partial | not_verified |
|---|---|---|---|
| Dòng ma trận (26) | 23 | 2 (TR-15 xoay vòng dưới tải; TR-26 PQ) | 1 (TR-25 federation) |
| SR bắt buộc (15) | 14 | 1 (SR-11) | 0 |
| SR tùy chọn (2) | 0 | 1 (SR-17) | 1 (SR-16) |
| CR (17) | 14 | 2 (CR-11, CR-17) | 1 (CR-16) |

D7 tổng hợp: kiến trúc mới chặn **98/98** ca tấn công; P0 **12/15** ca tấn công thành công; **146/146** dòng khớp mong đợi.

**Vì sao SR-11 chỉ `partial`:** tiêu chí ở GĐ0 ghi "trong lúc tải **k6** liên tục, SVID đổi serial mà tỷ lệ lỗi = 0". Bằng chứng hiện có:
- monitor mTLS 1 req/s trong lúc xoay (AT13-02: 0/152 lỗi);
- 16 lần xoay ở D2;
- rotate KEK khi service đang chạy (ROT 24/24);
- diễn tập SPIRE Server ngừng.

Benchmark k6 (60 s mỗi lần) không trùm lên một lần xoay. Đóng được bằng một lần chạy k6 trong lúc patch TTL (10-evaluation §10 mục 4).

## 3. Track J (rút gọn) — X25519MLKEM768

**Cách đo.** [scripts/gd7/pqc.py](../../scripts/gd7/pqc.py) chạy **bên trong image payment-svc** (`ghcr.io/just-vile/nt2205-payment-svc@sha256:7600…`: Python 3.12.16, OpenSSL 3.5.9, trustkit), `--network none`:
- Dựng chain giống SVID thật: Root P-384 → Intermediate P-256 `pathlen:1` → CA P-256 `pathlen:0` → leaf P-256 có đúng 1 URI SAN. Khóa dùng một lần, chỉ để đo, xóa cùng container.
- Bắt tay bằng chính `trustkit.tls.make_context`: TLS 1.3 only, `CERT_REQUIRED` hai phía, kiểm exact SPIFFE ID. Hai đầu nói chuyện qua cặp `MemoryBIO`, nên đếm byte chính xác theo từng chiều.
- 300 lần bắt tay mỗi biến thể, sau 20 lần khởi động.
- Python 3.12 không có API đặt nhóm TLS, nên mỗi biến thể chạy trong một tiến trình con có `OPENSSL_CONF` riêng (`Groups = …`). Biến thể `default` giữ nguyên cấu hình image, tức đúng như service trong cụm.
- Nhóm thật sự được chọn lấy từ `openssl s_client -brief` (cùng libssl, cùng cấu hình), đối chiếu với kích thước ServerHello.

**Kết quả** ([evidence/D9_pqc.csv](../../evidence/D9_pqc.csv)):

| Biến thể | Nhóm thương lượng | ClientHello | c→s | s→c | Tổng | Δ so X25519 | p50 (ms) | p95 (ms) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| **mặc định image** | **X25519MLKEM768** | 1 456 | 2 690 | 3 169 | 5 859 | **+2 323** | 2,771 | 4,111 |
| X25519 | X25519 | 222 | 1 456 | 2 080 | 3 536 | 0 | 2,332 | 3,195 |
| secp256r1 | prime256v1 | 255 | 1 489 | 2 114 | 3 603 | +67 | 2,280 | 3,079 |
| X25519MLKEM768 | X25519MLKEM768 | 1 398 | 2 632 | 3 169 | 5 801 | +2 265 | 2,507 | 3,437 |
| SecP256r1MLKEM768 | SecP256r1MLKEM768 | 1 431 | 2 665 | 3 202 | 5 867 | +2 331 | 2,674 | 3,947 |

Thời gian là tổng CPU của cả hai phía trên laptop. Đây là độ trễ tương đối, không phải độ trễ mạng.

**Ý nghĩa.**
- **Thiết kế GĐ0 (M5) ghi nhóm X25519/secp256r1, nhưng thực tế trustkit mặc định dùng nhóm lai `X25519MLKEM768`.** GĐ3 đã ghi nghi vấn này ("nhóm thực tế chưa đo — để GĐ6/GĐ7"). Python 3.12 không đặt được danh sách nhóm, OpenSSL 3.5 ưu tiên `X25519MLKEM768`, và mọi service dùng chung một base image. Vì vậy các số đo mTLS ở GĐ6 (bắt tay mỗi request +1,30 ms) đã gồm chi phí này. Đây là **suy luận** từ cùng libssl và cùng cấu hình; chưa pcap trong cụm.
- Chi phí lai:
  - **+2,3 KB mỗi lần bắt tay (+66 %)**: ClientHello mang hai key share (hybrid 1 216 B + X25519 32 B), ServerHello mang ciphertext ML-KEM 1 088 B.
  - CPU **+0,18 ms** khi chỉ một key share, **+0,44 ms** với mặc định (sinh thêm khóa X25519).
  - Với kết nối giữ lại (cấu hình chính), chi phí này chỉ trả một lần cho mỗi kết nối.
- OpenSSL 3.5 quảng bá cả thuật toán chữ ký ML-DSA, nhưng chứng chỉ vẫn là ECDSA. **Chỉ claim** tính chất hậu lượng tử cho **trao đổi khóa TLS 1.3 giữa hai đầu OpenSSL 3.5**. Xác thực, PKI, token vẫn là ECDSA. Đoạn gateway → Kourier (HTTP), Vault (Go) và PostgreSQL chưa đo (R-19).

## 4. Kiểm chứng checker

Một checker luôn trả "đạt" thì vô giá trị, nên ta kiểm thử đột biến trên bản sao, đưa vào ba thay đổi sai:
- đổi TR-25 thành `verified`;
- trỏ `evidence/D3_authentication.csv` của TR-01 sang tên không tồn tại;
- đổi `T-02` thành `T-99`.

Checker báo đủ 4 vi phạm rồi thoát mã 1:

```
- TR-01: verified nhưng thiếu file bằng chứng ['evidence/D3_nope.csv']
- TR-25: verified nhưng không có file bằng chứng
- không dòng nào phủ ['T-02']
- SR-16: status 'not_verified' ≠ suy từ dòng 'verified'
```

Khôi phục file thì checker báo lại "ĐẠT — không vi phạm".

## 5. Lỗi tìm thấy và sửa trong GĐ7

| Hiện tượng | Nguyên nhân | Sửa |
|---|---|---|
| Checker đếm AT-08 = 10 ca, trong khi GĐ6 báo 9 | Bộ chọn khớp theo tiền tố `case_id` nên lấy cả AT08-09. Ca này có `at = AT-11`: là ca leo scope ở sts, đặt tên theo kịch bản GĐ4 | Chỉ khớp tiền tố khi `at` không phải mã `AT-xx` (các dòng diễn tập/đối chứng có `at` mô tả). Sau khi sửa: AT-08 9/9, AT-11 17/17, khớp GĐ6 |
| `negotiated_group = unknown` cho X25519/P-256 | `openssl s_client -brief` (3.5) chỉ in "Negotiated TLS1.3 group" cho nhóm lai/PQ; nhóm cổ điển in "Peer Temp Key: X25519, 253 bits" hoặc "ECDH, prime256v1, 256 bits" | Đọc cả hai dạng |
| TR-01/TR-26 báo thiếu bằng chứng ở lần chạy đầu | `trace-check.txt` và D9 chưa tồn tại (thứ tự chạy) | `make gd7` chạy pqc → d1 → d9 → trace; lần chạy thứ hai đạt |
| Tiêu đề `pqc-summary.txt` có đường dẫn `\` | `os.path.relpath` trên Windows | Chuẩn hóa `/` |
| Mô tả M5 trong thiết kế GĐ0 không khớp thực tế (nhóm X25519/secp256r1) | Python 3.12 không đặt được danh sách nhóm; OpenSSL 3.5.9 mặc định ưu tiên `X25519MLKEM768` | Ghi kết quả đo vào báo cáo cuối §8.1/§8.4. Giữ nguyên tài liệu GĐ0 làm mốc |

## 6. Sai khác so với kế hoạch và lý do

| Kế hoạch | Thực hiện | Lý do |
|---|---|---|
| `docs/traceability.csv`, `docs/10-evaluation.md` | `docs/GD7/traceability.csv`, `docs/GD7/10-evaluation.md`; bản GĐ0 giữ nguyên | Theo yêu cầu "nơi ghi tài liệu: GD7"; bản GĐ0 là mốc so sánh |
| Ma trận "Threat → SR → CR → Mechanism → Control → Test → Evidence" | Thêm cột Invariant, Track, rủi ro còn lại và 7 cột kiểm tự động | Invariant là trục của đặc tả Topic 26; cột tự động để "có bằng chứng" là kiểm được |
| Track J: X25519MLKEM768 **tại gateway**, đo trong cụm | Đo bằng image payment-svc + trustkit trong Docker cục bộ | Không cần bật lab (chi phí); cùng image, cùng libssl, cùng code TLS với cụm. Giới hạn ghi ở §3 và R-19 |
| Track I | Không làm | "Nếu còn thời gian": ưu tiên hoàn thiện ma trận, đánh giá, báo cáo; SR-16 ghi not_verified |
| "Đồng hồ revocation-to-deny trên dashboard" (GĐ6 chuyển sang GĐ7) | Chuyển sang GĐ8 (demo) | Cần cụm đang chạy; số đo đã có trong D7/D2 + biểu đồ dòng thời gian AT-13 |
| D1 Service Ontology (không có trong lịch giai đoạn) | Dựng ở GĐ7 từ D2 | Đặc tả §14 yêu cầu D1–D9; D2 đã có đủ trường instance/host |

## 7. Việc cần làm tay
Không có.

## 8. Rủi ro và giới hạn còn lại
Danh mục đầy đủ (R-01…R-22) nằm ở [10-evaluation.md §6](10-evaluation.md#6-rủi-ro-còn-lại). Riêng về GĐ7:
- Checker kiểm **tính nhất quán và sự tồn tại** của bằng chứng, không kiểm nội dung file txt/json ngoài D7. Các dòng ngoài D7 (TR-13, 17, 18, 20–23) dựa vào báo cáo GĐ1–GĐ5 đã ghi kết quả.
- D7 là một lần chạy chính (`20261215T034627Z`).
- Track J đo ngoài cụm.

## 9. Cách chạy lại
```bash
make gd7-trace        # ma trận ↔ evidence/ → docs/GD7/evidence/trace-check.txt (mã 1 nếu vi phạm)
make gd7-pqc          # Docker cục bộ, image payment-svc theo services/images.lock → docs/GD7/evidence/raw/pqc-<TS>.jsonl
make gd7-d9           # evidence/D9_pqc.csv + docs/GD7/evidence/pqc-summary.txt (lấy file pqc-*.jsonl mới nhất)
make gd7-d1           # evidence/D1_service_ontology.csv
make gd7              # tất cả, theo thứ tự trên
```
Không cần bật lab. Bằng chứng ở [evidence/](evidence/), dữ liệu thô ở [evidence/raw/](evidence/raw/). Các file này không chứa khóa: PKI đo sinh trong `tempfile` của container, file JSONL chỉ có kích thước và thời gian. gitleaks v8.28.0 (`--redact`, cấu hình `.gitleaks.toml`) quét `docs/GD7/`, `evidence/`, `scripts/gd7/`: 0 phát hiện.
