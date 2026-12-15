# tests/ — pytest cho AT-01 … AT-15 (GĐ6, Pha 9)

Bộ tấn công chạy trên cụm thật. Mỗi AT được thử trên cả baseline P0 (khi kế hoạch có cột P0) và trên kiến trúc mới. Kết quả nằm ở [evidence/D7_attacks.csv](../evidence/D7_attacks.csv), mỗi ca một dòng, có cột expected/actual. Danh sách kịch bản và liên kết SR: [docs/GD0/traceability.csv](../docs/GD0/traceability.csv). Báo cáo: [docs/GD6/README.md](../docs/GD6/README.md).

```bash
make lab-up && make unseal
make gd6-attacks                                  # ≈ 45 phút, toàn bộ AT + diễn tập SPIRE Server ngừng
python -X utf8 -m pytest tests -k "at08 or at13" -v   # chạy một phần; D7 chỉ thay hàng của các suite vừa chạy lại
GD6_REVOKE_TTL=10m python -X utf8 -m pytest tests -k at13 -v   # TTL dùng khi diễn tập thu hồi (mặc định 5m)
```

| File | Vai trò |
|---|---|
| `test_attacks.py` | Mỗi AT có một test, test này khẳng định MỌI ca của AT đó PASS. Có ít nhất một ca tấn công trên kiến trúc mới, và có ca P0 nếu kế hoạch yêu cầu. Thêm test diễn tập SPIRE Server ngừng. |
| `conftest.py` | `Suites`: mỗi suite chạy trên cp-01 đúng một lần trong một phiên, các test dùng chung kết quả. Suite gồm `gd3` (C-/D-xx), `gd4-authz`, `gd4-failclosed`, `gd5-keys`, `gd6-p0`, `gd6-at02`, `gd6-at05`, `gd6-at13`, `gd6-spire-down`, `gd6-at15`, `at14`. Khi phiên kết thúc, kết quả được gộp vào D7 và ghi ra `docs/GD6/evidence/summary-attacks-*.txt`. |
| `lab.py` | SSH, đẩy script lên cp-01 (CRLF→LF), `guard()` từ chối mọi đầu ra chứa JWT, token `hvs.` hoặc khóa riêng, chuẩn hóa hàng D7. |

Kịch bản do script từ xa thực thi: [scripts/gd3/remote.sh](../scripts/gd3/remote.sh) (mTLS/RFC 9421), [scripts/gd4/remote.sh](../scripts/gd4/remote.sh) (OPA, sts), [scripts/gd5/remote.sh](../scripts/gd5/remote.sh) (Vault Transit), [scripts/gd6/remote.sh](../scripts/gd6/remote.sh) (P0, AT-02/05/13/15, SPIRE Server ngừng), [scripts/gd5.sh](../scripts/gd5.sh) `secrets` (gitleaks).

Các cột của D7: `at, case_id, kind (attack|control|drill), system (P0|new), track, invariant, scenario, attacker, target, expected_decision, expected_reason, actual_decision, actual_reason, http_status, result (PASS|FAIL), attack_blocked, metric (JSON: revocation_to_deny_s, restore_to_ok_s, …), suite, run_ts`.
