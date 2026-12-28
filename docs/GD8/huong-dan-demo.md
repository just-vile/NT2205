# Hướng dẫn thao tác buổi demo: cửa sổ, lệnh, file

Tài liệu này là **bảng điều khiển** cho người trình bày. Nó trả lời: mở cửa sổ nào, gõ gì ở cửa sổ nào, theo thứ tự nào, mở file nào để chiếu.
- Lệnh chi tiết của từng cảnh: [demo-manual.md](demo-manual.md) (gõ tay, đã chạy thử trên cụm 17/12/2026).
- Lời dẫn, điều cần chỉ ra, câu hỏi hội đồng: [demo-script.md](demo-script.md).
- Thứ tự cảnh: **1 → 8 → 10 → 9 (+ 11 trong lúc chờ)**.

Trạng thái lần kiểm gần nhất (22/12/2026): `make lab-up` + `make unseal` + `make gd8-preflight` → **17/17 ✔**; `payments-kek` đang ở **v10** (sau cảnh 9 sẽ thành v11); file `~/demo/env.sh` đã tạo trên cp-01.

---

## 1. Các cửa sổ cần mở

Dùng terminal của VS Code với profile **Git Bash** (nút `+ ▾` → *Git Bash*), đổi tên từng tab cho dễ nhận (chuột phải vào tab → *Rename*). Phông ≥ 14 pt, cửa sổ A rộng ≥ 160 cột.

> ⚠ **Nên chạy lệnh của laptop trong Git Bash**: dấu nhắc có dạng `ASUS@… MINGW64 /d/MSc/…/code $`. Mọi target `make` đã chạy thử trong Git Bash.
> Trong cmd/PowerShell, lệnh `bash` có thể trỏ tới **bash của WSL** (`ubuntu@LAPTOP…:/mnt/d/…`). Từ 22/12/2026, `vault/vault.sh` cũng chạy được trong WSL: script tự tìm các mảnh unseal ở `/mnt/c/Users/<user>/.nt2205`, dùng `python3` và bỏ ký tự CRLF của file passphrase. Các script khác (`make lab-up`, `make gd8-*`, …) chưa chạy thử trong WSL.
> Nếu buộc phải chạy Git Bash từ cmd: `"C:\Program Files\Git\bin\bash.exe" vault/vault.sh kek-status`.

| # | Tên tab | Ở đâu | Dùng để | Mở bằng |
|---|---|---|---|---|
| 1 | **LAPTOP** | Git Bash, thư mục `code/` | bật lab, unseal, preflight, xoay KEK (cảnh 9), cảnh 11, dọn dẹp | `cd /d/MSc/2026-2027_Sem1/Cryptography/project/code` |
| 2 | **GRAFANA** | Git Bash, thư mục `code/` | đường hầm SSH tới Grafana, **để mở suốt buổi** | `make gd8-grafana` |
| 3 | **A — cp-01** | SSH vào cp-01 | chạy cảnh 1–8, 10, 9 | `ssh -F infra/ssh_config cp-01` rồi `source ~/demo/env.sh` |
| 4 | **B — cp-01** | SSH vào cp-01 | vòng gọi mTLS mỗi giây trong cảnh 9 | `ssh -F infra/ssh_config cp-01` rồi `source ~/demo/env.sh` |
| 5 | Trình duyệt | — | Grafana http://localhost:3000, dashboard "NT2205 — Khóa, secret và audit (GĐ5)" | đăng nhập `admin` (mật khẩu: §2 bước 6) |
| 6 | VS Code (editor) | — | file để copy lệnh và file để chiếu (§1.1) | — |
| 7 | Slide | — | mở đầu (ontology, sơ đồ F0–F14) và phần kết | ☐ chưa có |

### 1.1 File mở sẵn trong VS Code

| File | Vai trò | Dùng ở |
|---|---|---|
| [docs/GD8/demo-manual.md](demo-manual.md) | **nguồn copy lệnh** của mọi cảnh (để ở split bên cạnh terminal) | suốt buổi |
| [docs/GD8/demo-script.md](demo-script.md) | lời dẫn, điểm cần chỉ, câu hỏi hội đồng (§4) | suốt buổi (màn hình riêng nếu có) |
| [docs/GD7/traceability.csv](../GD7/traceability.csv) | ma trận truy vết yêu cầu → bằng chứng | cảnh 11 |
| [docs/GD6/evidence/at13-timeline-20261215T034627Z.png](../GD6/evidence/at13-timeline-20261215T034627Z.png) | dòng thời gian thu hồi AT-13 | cảnh 9 (đối chiếu số đo) |
| [docs/GD6/evidence/bench-latency-20261215T034627Z.png](../GD6/evidence/bench-latency-20261215T034627Z.png) | độ trễ P0 so với kiến trúc mới | cảnh 11 |
| [docs/GD6/evidence/bench-coldstart-20261215T034627Z.png](../GD6/evidence/bench-coldstart-20261215T034627Z.png) | cold start Knative + cấp SVID | cảnh 2 (khi không bắt được cold start) |
| [docs/GD7/report.md](../GD7/report.md) | báo cáo cuối, rủi ro tồn dư | phần kết / hỏi đáp |

### 1.2 File trên cp-01 (đã có sẵn, không cần gõ)

| File | Nội dung | Tạo bởi |
|---|---|---|
| `~/demo/env.sh` | biến (`$ORDER`, `$PAYMENT`, `$CA`, `$KOURIER`…) và hàm (`pods`, `wake`, `token`, `edge`, `authn`, `tk`, `probe`, `probe5`, `jwt`) = khối 0.2 của demo-manual | tạo 22/12/2026 |
| `~/gd8/root-ca.crt`, `probe.py`, `probe5.py`, `attack.py`, `images.lock` | Root CA, công cụ của bộ kiểm thử GĐ3–GĐ5 | `make gd8-preflight` (đẩy lại mỗi lần chạy) |
| `~/gd6/cluster-spiffe-ids.yaml` | 6 ClusterSPIFFEID gốc, dùng để **khôi phục** ở cảnh 9 | `make gd8-preflight` |

Nếu `~/demo/env.sh` bị mất: mở terminal A, `mkdir -p ~/demo && cd ~/demo`, dán nguyên khối 0.2 của demo-manual (dòng `mkdir …` tới `pods; wake`). Hoặc từ LAPTOP:
```bash
sed -n '25,62p' docs/GD8/demo-manual.md | ssh -F infra/ssh_config cp-01 'mkdir -p ~/demo && cat > ~/demo/env.sh'
```

---

## 2. Trước buổi demo (T − 30 phút)

| Bước | Cửa sổ | Lệnh | Kết quả đúng | Thời gian |
|---|---|---|---|---|
| 1 | LAPTOP | `make lab-up` | 3 EC2 `running`, `SSH OK` ×3. Nếu SSH lỗi (IP nhà đổi): `make lab-ip` rồi chạy lại | ~2 phút |
| 2 | LAPTOP | `make unseal` | `Sealed false`. Nếu báo *Không gọi được vault-0*: k3s chưa lên, chờ 1 phút rồi chạy lại | ~1 phút |
| 3 | — | **chờ 1–2 phút** | SPIRE Server chỉ chạy lại sau khi Vault unseal; service đang ở `svid_wait` | 2 phút |
| 4 | LAPTOP | `make gd8-preflight` | **17 dòng ✔** (tạo lại pod `rogue/gd3-attacker`, `edge/gd4-user` nếu thiếu; đẩy `~/gd8`, `~/gd6`) | ~1 phút |
| 5 | GRAFANA | `make gd8-grafana` | in `Grafana: http://localhost:3000`, giữ nguyên tab | — |
| 6 | LAPTOP | lệnh lấy mật khẩu Grafana (khối ngay dưới bảng) | mật khẩu admin Grafana. **Làm trước khi chiếu màn hình**, đăng nhập sẵn trong trình duyệt | — |
| 7 | A — cp-01 | `ssh -F infra/ssh_config cp-01` → `source ~/demo/env.sh` | in `OR=… RE=… GW=… PA=…` và `payment-svc: HTTP 200 sau …s`. Dòng lỗi `jsonpath … index out of bounds` ở đầu là bình thường (payment-svc đang 0 pod, `wake` đánh thức nó) | ~10 s |
| 8 | A — cp-01 | dán khối **0.3 "Kiểm nhanh"** của demo-manual | 3 node Ready, `Sealed false`, 6 ClusterSPIFFEID, TTL rỗng, `tk … whoami` in SPIFFE ID order-svc | — |
| 9 | B — cp-01 | `ssh -F infra/ssh_config cp-01` → `source ~/demo/env.sh` | như bước 7; để chờ đến cảnh 9 | — |
| 10 | LAPTOP | `bash vault/vault.sh kek-status` | `latest = min_decryption = vN` (ghi lại N, hiện tại 10) | — |
| 11 | — | (tùy chọn) để yên **≥ 5 phút** không gọi payment-svc | payment-svc về 0 pod → cảnh 2 thấy được cold start. Kiểm: `kubectl -n shop get pod -l serving.knative.dev/service=payment-svc` không còn pod | 5 phút |

Bước 6 (mật khẩu Grafana):
```bash
ssh -F infra/ssh_config cp-01 "kubectl -n observability get secret grafana-admin -o jsonpath='{.data.admin-password}' | base64 -d"; echo
```

Nếu muốn chạy thử cho nóng SSH/exec mà không đánh thức payment-svc: ở LAPTOP chạy `make gd8-scene N=1`.

---

## 3. Trong buổi demo: từng cảnh

Cách gõ: copy **nguyên khối** của cảnh từ demo-manual và dán vào cửa sổ ghi ở cột 2. Dán cả khối nhiều dòng một lần được; với khối có heredoc (`cat <<YAML … YAML`, `root-shell <<'EOF' … EOF`) **phải** dán trọn từ dòng mở tới dòng đóng.

Dự phòng cho mọi cảnh: nếu một bước sai hoặc mất mạng, ở LAPTOP chạy `make gd8-scene N=k` (chạy bằng script, tự so ✔/✘) hoặc `make gd8-offline N=k` (chiếu kết quả đã ghi, không cần cụm).

| Cảnh | Cửa sổ | Gõ / dán | Chỉ cho hội đồng | Thời lượng |
|---|---|---|---|---|
| Mở đầu | Slide | — | Service ≠ Instance ≠ Host, sơ đồ F0–F14 | 0:45 |
| **1** Chuỗi tin cậy | A | demo-manual **Cảnh 1** | chain 3 chứng chỉ; `openssl verify` → `OK`; bỏ Intermediate → `error 20`; Root P-384, Intermediate `pathlen:1` + `nameConstraints URI:nt2205.lab`; selector có digest image | 1:15 |
| **2** Service ≠ Instance | A | demo-manual **Cảnh 2** (gồm lệnh `pods` cuối phần scale — **bắt buộc**, vì `$OR` đổi) | 3 pod, 3 IP, 3 serial, **cùng** SPIFFE ID; payment-svc từ 0 pod: HTTP 200 sau vài giây có cấp SVID. Không bắt được cold start → chiếu `bench-coldstart-*.png` | 1:30 |
| **3** AT-01 | A | demo-manual **Cảnh 3** (định nghĩa `fake`, `mtls_fake` — cảnh 4 dùng lại) | P0: `201 Created`, log chỉ có `caller_ip`. Mới: `no_client_certificate`; cert tự ký mang ID order-svc → `chain_untrusted` (lý do phía server, không có IP) | 1:00 |
| **4** Đúng SPIFFE ID | A | demo-manual **Cảnh 4** | AT-04 `403 caller_not_permitted`; trỏ sang gateway → `spiffe_id_not_allowed`; `evil.lab` → `chain_untrusted`; TLS 1.2 → `tls_version_rejected` | 1:00 |
| **5** Replay / sửa request | A | demo-manual **Cảnh 5** (định nghĩa hàm `send`) | `token_required` → `nonce_replay` → `content_digest_mismatch` → `signature_invalid` ×3 → `signature_missing`. **Không** `cat signed.jsonl` (có JWT-SVID còn hạn) | 1:15 |
| **6** AuthN ≠ AuthZ, OPA ngừng | A | demo-manual **Cảnh 6** — chạy **đến hết** phần "khôi phục OPA (BẮT BUỘC)" | AT-08 `403 caller_not_permitted` ×2 + log authz; OPA 0 pod → `403 pdp_timeout`; khôi phục → `{"status":"ok"}` và `201` | 1:30 |
| **7** Ủy quyền RFC 8693 | A | demo-manual **Cảnh 7** | token ủy quyền: `sub`=alice, `act.sub`=order-svc, `aud`=payment-svc, TTL 120 s, `cnf`; AT-10 `delegation_typ_invalid`; AT-11 `scope_exceeds_subject`, `exchange_target_not_allowed`, `delegation_actor_mismatch`; luồng dương `201` (ghi `trace_id` vào `~/demo/trace` cho cảnh 10) | 1:45 |
| **8** Khóa / secret theo ID | A | demo-manual **Cảnh 8** | `ct` + `wdek=vault:vN:…`; AT-12 decrypt `403`, mượn role → `invalid subject`, JWT tự ký → `failed to verify`; DB `42501` / view ok / lease 900 s; AT-14: P0 dùng `p0-env`, 5 service mới 0 secret | 1:15 |
| **10** Trace + chuỗi băm | A | demo-manual **Cảnh 10** | 14 sự kiện cùng `trace_id` gateway → order → sts → payment; `khớp` / sửa 1 trường → `LỆCH hash`; điểm neo ký Ed25519 | 1:15 |
| **9** Thu hồi + xoay KEK | B, A, LAPTOP | §3.1 bên dưới | xoay ở ~0,5 TTL, 0 lỗi; thu hồi → bị từ chối sau ≤ 120 s; khôi phục ~4 s; KEK vN → vN+1, rewrap `failed 0` | bắt đầu 0:15 |
| **11** Tổng kết | LAPTOP | `python scripts/gd8/offline.py summary` + mở `traceability.csv`, `bench-latency-*.png` | P0 12/15 ca thành công; mới chặn 98/98; truy vết 23/2/1; p50 1,25 → 17,76 ms; PQ +2,3 KB | 2:30 (trong lúc chờ cảnh 9) |
| Kết | Slide | — | giới hạn và rủi ro tồn dư (report.md) | 0:30 |

### 3.1 Cảnh 9 chi tiết (nhiều cửa sổ nhất)

1. **B — cp-01**: dán khối "Terminal B" của demo-manual (vòng keepalive chạy nền + vòng `tk … call` mỗi giây). Thấy `status 200` liên tục.
2. **A — cp-01**: dán hàm `svid()` và gọi `svid` → `ttl_s ≈ 3610`.
3. **A**: `kubectl patch clusterspiffeid payment-svc …ttl 2m` rồi vòng `while sleep 2; do … svid; done`. **Ctrl+C** khi `ttl_s` ≈ 130 (5–8 s). Chờ khoảng 60–70 s để thấy serial đổi (B vẫn 200, `server_serial` đổi).
   → **Trong lúc chờ: chuyển sang LAPTOP trình bày cảnh 11.**
4. **A**: `svid` (ghi `not_after`), `kubectl delete clusterspiffeid payment-svc`, `entry show` → `Found 0 entries`.
   → **Lại chờ ≤ 120 s: tiếp tục cảnh 11.** Quay lại B: thấy `certificate has expired` sau `not_after`.
5. **A — BẮT BUỘC**: `kubectl apply -f ~/gd6/cluster-spiffe-ids.yaml`; kiểm TTL rỗng. B trở lại 200 sau ~4 s.
6. **B**: Ctrl+C, rồi `kill %1`.
7. **Xoay KEK**:
   - **LAPTOP**: `bash vault/vault.sh kek-status`, rồi khối `root-shell` thứ nhất (rotate) → `latest_version` N+1, `min_decryption_version` vẫn N.
   - **A**: khối "cp-01: thanh toán mới dùng vN+1…" (tạo đơn mới → `kek_version` N+1; tạo Job rewrap bằng heredoc YAML — dán trọn; chờ `complete`; `failed 0`).
   - **LAPTOP**: khối `root-shell` thứ hai (retire) — **chỉ sau khi rewrap `failed = 0`**.

Rút gọn khi thiếu giờ: bỏ bước 7 (xoay KEK), hoặc ở LAPTOP chạy `GD8_SKIP_KEK=1 make gd8-scene N=9`.

---

## 4. Sau buổi demo

| Cửa sổ | Lệnh | Kiểm |
|---|---|---|
| A — cp-01 | 3 lệnh kiểm trong mục "Dọn dẹp sau buổi demo" của demo-manual | order-svc `1`, OPA ready `1`, TTL payment-svc rỗng |
| A — cp-01 | `rm -f ~/demo/fake.key ~/demo/signed.jsonl ~/demo/t.json` rồi `exit` | — |
| B — cp-01 | `exit` | — |
| GRAFANA | Ctrl+C | đóng đường hầm |
| LAPTOP | `make gd8-clean` | xóa pod demo |
| LAPTOP | `make lab-down` | **tắt 3 EC2 để không tốn tiền** |

---

## 5. Sự cố hay gặp

| Hiện tượng | Xử lý (cửa sổ) |
|---|---|
| `502` / `ReadTimeout` ở gateway | A: `wake` rồi gửi lại |
| `tk …` không in gì, `$OR` trỏ pod cũ | A: `pods` |
| `kubectl logs $(PA)` lỗi | A: `wake` (payment-svc đang 0 pod) |
| `delegation_cnf_mismatch` (cảnh 7) | A: lấy lại `TK=$(token alice "openid orders:create payments:create")` rồi chạy lại |
| Lỡ Ctrl+C giữa cảnh 6 | A: `kubectl -n security scale deploy/opa-opa-kube-mgmt --replicas=1` |
| Lỡ Ctrl+C giữa cảnh 9 | A: `kubectl apply -f ~/gd6/cluster-spiffe-ids.yaml` và `kubectl patch clusterspiffeid payment-svc --type=json -p '[{"op":"remove","path":"/spec/ttl"}]'` |
| Mở lại terminal A/B giữa buổi | `ssh -F infra/ssh_config cp-01`, `source ~/demo/env.sh`. Hàm của từng cảnh (`fake`, `mtls_fake`, `send`, `xchg`, `Q`, `v`, `svid`) phải dán lại phần định nghĩa từ demo-manual |
| `vault.sh`: `python: command not found`, `Can't open "/home/ubuntu/.nt2205/…"`, `generate-root không hoàn tất` | Đang chạy `vault.sh` bản cũ trong WSL (bản hiện tại đã hỗ trợ WSL) → mở tab **Git Bash** rồi chạy lại. Phiên generate-root dở dang được script tự hủy ở lần chạy sau; muốn hủy ngay: `ssh -F infra/ssh_config cp-01 "kubectl -n security exec vault-0 -c vault -- vault operator generate-root -cancel"` |
| SSH không vào được (IP mạng đổi) | LAPTOP: `make lab-ip` |
| Lab tắt / Vault sealed | LAPTOP: `make lab-up && make unseal`, chờ 2 phút, `make gd8-preflight` (~5 phút) |
| Mất mạng hẳn | LAPTOP: `make gd8-offline N=k` cho cảnh k; `make gd8-offline` cho tổng kết |

---

## 6. Checklist in ra

- [ ] `make lab-up` → `make unseal` → chờ 2 phút → `make gd8-preflight` 17/17 ✔
- [ ] Tab GRAFANA: `make gd8-grafana`; trình duyệt đã đăng nhập, mở dashboard GĐ5
- [ ] Tab A, B: `ssh … cp-01` + `source ~/demo/env.sh`; khối 0.3 ở A đạt
- [ ] VS Code: mở demo-manual.md (split), demo-script.md, traceability.csv, 3 ảnh PNG GĐ6, report.md
- [ ] Ghi lại phiên bản KEK hiện tại (`bash vault/vault.sh kek-status`)
- [ ] (tùy chọn) để payment-svc về 0 pod trước cảnh 2
- [ ] Slide mở sẵn
- [ ] Sau buổi: khôi phục OPA/ClusterSPIFFEID đã kiểm, `make gd8-clean`, `make lab-down`
