# evidence/ — bằng chứng thô theo corpus D1–D9 của đặc tả

`D1_service_ontology.csv`, `D2_credential_lifecycle.csv`, `D3_authentication.csv`, `D4_authz.csv`, `D5_delegation.csv`, `D6_key_use.csv`, `D7_attacks.csv`, `D8_perf.csv`, `D9_pqc.csv`. Bằng chứng riêng của GĐ0 nằm ở [docs/GD0/evidence/](../docs/GD0/evidence/).

| File | Giai đoạn | Sinh bởi |
|---|---|---|
| `D1_service_ontology.csv` — mỗi workload instance đã quan sát (pod): service_id, SPIFFE ID, instance_id, host (node), IP, runtime, revision/image, trust domain, thời điểm tạo, SVID đầu tiên, hạn SVID cuối, số serial đã thấy. Suy từ D2 (không đo lại) để thấy Service ≠ Instance ≠ Host | GĐ7 | `make gd7-d1` |
| `D2_credential_lifecycle.csv` | GĐ2 | `make gd2-rotation` |
| `D3_authentication.csv` | GĐ3 | `make gd3-tests` |
| `D4_authz.csv` — mỗi quyết định PEP (caller, serial SVID, subject, actor, tenant, resource, action, decision, reason, `policy_version`, rule, pdp_ms, trace_id) | GĐ4 | `make gd4-verify gd4-tests gd4-failclosed` → `make gd4-report` |
| `D5_delegation.csv` — mỗi bước ủy quyền (token người dùng, yêu cầu đổi, cấp ở sts với jti/kid/key_version/cnf, kiểm ở payment-svc) | GĐ4 | như trên |
| `D6_key_use.csv` — mỗi lần dùng KEK (wrap/unwrap/rewrap, key_version, payment_id, tenant), credential DB động (user, lease, TTL hiệu dụng), đăng nhập Vault, điểm neo audit — kèm `spiffe_id`, `svid_serial`, `policy_version`, `trace_id`, vị trí chuỗi băm; và từng request trong audit device của Vault (role, đường dẫn, lỗi) | GĐ5 | `make gd5-verify gd5-tests gd5-tamper gd5-dbcreds rotate-kek` → `make gd5-report` |
| `D7_attacks.csv` — mỗi ca tấn công / đối chứng / diễn tập của AT-01…AT-15, trên P0 và kiến trúc mới: `expected_decision`/`expected_reason` và `actual_decision`/`actual_reason`, `result` PASS/FAIL, `attack_blocked`, `metric` (JSON: `revocation_to_deny_s`, `restore_to_ok_s`, `outage_s`, `vault_login_gap_s`, …) | GĐ6 | `make gd6-attacks` (pytest [tests/](../tests/)) |
| `D8_perf.csv` — độ trễ k6 theo cấu hình × lần chạy (n, avg, p50/p90/p95/p99, max, lỗi, vòng bị bỏ), trung bình 3 lần chạy với min–max, chênh lệch so với P0; cold start Knative có/không SVID; số đo vòng đời (AT-05, AT-13, SPIRE Server ngừng) | GĐ6 | `make gd6-bench gd6-cold` → `make gd6-report` |
| `D9_pqc.csv` — bắt tay TLS 1.3 của trustkit theo nhóm trao đổi khóa (mặc định image, X25519, P-256, X25519MLKEM768, SecP256r1MLKEM768): nhóm thương lượng, byte mỗi chiều, ClientHello, p50/p95/p99, phiên bản OpenSSL/Python, digest image. Đo trong image payment-svc bằng Docker cục bộ (Track J rút gọn) | GĐ7 | `make gd7-pqc gd7-d9` |
