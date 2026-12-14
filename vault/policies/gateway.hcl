# gateway (spiffe://nt2205.lab/ns/edge/sa/gateway) — GĐ5. Không quyền nghiệp vụ, không DB, không KEK.
# Chỉ ký điểm neo audit của chính nó.
path "transit/sign/audit-anchor-gateway" {
  capabilities = ["update"]
}
path "auth/token/revoke-self" {
  capabilities = ["update"]
}
