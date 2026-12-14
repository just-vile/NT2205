# evidence/ — bằng chứng thô theo corpus D1–D9 của đặc tả

`D2_credential_lifecycle.csv`, `D3_s2s_auth.csv`, `D4_authz.csv`, `D5_delegation.csv`, `D6_key_use.csv`, `D7_attacks.csv`, `D8_perf.csv`, `D9_pqc.csv`. Bằng chứng riêng của GĐ0 nằm ở [docs/GD0/evidence/](../docs/GD0/evidence/).

| File | Giai đoạn | Sinh bởi |
|---|---|---|
| `D2_credential_lifecycle.csv` | GĐ2 | `make gd2-rotation` |
| `D3_authentication.csv` | GĐ3 | `make gd3-tests` |
| `D4_authz.csv` — mỗi quyết định PEP (caller, serial SVID, subject, actor, tenant, resource, action, decision, reason, `policy_version`, rule, pdp_ms, trace_id) | GĐ4 | `make gd4-verify gd4-tests gd4-failclosed` → `make gd4-report` |
| `D5_delegation.csv` — mỗi bước ủy quyền (token người dùng, yêu cầu đổi, cấp ở sts với jti/kid/key_version/cnf, kiểm ở payment-svc) | GĐ4 | như trên |
| `D6_key_use.csv` — mỗi lần dùng KEK (wrap/unwrap/rewrap, key_version, payment_id, tenant), credential DB động (user, lease, TTL hiệu dụng), đăng nhập Vault, điểm neo audit — kèm `spiffe_id`, `svid_serial`, `policy_version`, `trace_id`, vị trí chuỗi băm; và từng request trong audit device của Vault (role, đường dẫn, lỗi) | GĐ5 | `make gd5-verify gd5-tests gd5-tamper gd5-dbcreds rotate-kek` → `make gd5-report` |
