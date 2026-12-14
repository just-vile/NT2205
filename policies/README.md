# policies/ — policy Rego cho OPA (GĐ4, Track E)

| File | Vai trò |
|---|---|
| [nt2205/authz.rego](nt2205/authz.rego) | `package nt2205.authz`: `policy_version`, ma trận quyền P1–P9, bảng ủy quyền `delegations`, chuỗi kiểm tra có thứ tự, `decision` |
| [nt2205/main.rego](nt2205/main.rego) | `system.main := data.nt2205.authz.decision` — PEP gọi `POST /` (decision mặc định, endpoint duy nhất không cần token quản trị) |
| [nt2205/authz_test.rego](nt2205/authz_test.rego) | 38 `opa test` (không nạp vào OPA) |
| [manifest.json](manifest.json) | `policy_version` + SHA-256 của các file Rego được nạp; `deploy.sh policies` ghi vào annotation ConfigMap |

Input: `{caller_spiffe_id, subject, actor, resource{service,type,id,owner_tenant}, action, tenant, context{authn, trace_id,
service, token{kind,verified,scopes}, exchange{audience,scopes,subject_scopes}}}`.
Output: `{allow, reason, policy_version, rule[, granted_scopes]}` — luôn là object, mặc định từ chối; lý do là kiểm tra
đầu tiên trượt (`caller_not_permitted`, `token_required`, `actor_mismatch`, `scope_insufficient`, `tenant_mismatch`,
`exchange_*`…). Ma trận gọi: [docs/GD0/identities.md](../docs/GD0/identities.md) §3; chi tiết: [docs/GD4/README.md](../docs/GD4/README.md) §3.

Đổi policy: sửa Rego → `python scripts/gd4/policy_manifest.py bump X.Y.Z "ghi chú"` (đổi `policy_version` trong Rego và
manifest) → `make test` (opa test + `policy_manifest.py check`) → `bash scripts/cluster.sh deploy policies`.
