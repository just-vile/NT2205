# policies/ — policy Rego cho OPA (GĐ4)

Input: `{caller_spiffe_id, subject, actor, resource, action, tenant, context}`; output có `allow`, `reason`, `policy_version`. Kiểm tra bằng `opa test` trong `make test`. Ma trận gọi được phép: [docs/GD0/identities.md](../docs/GD0/identities.md) §3.
