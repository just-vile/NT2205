# order-svc (spiffe://nt2205.lab/ns/shop/sa/order-svc) — GĐ5.
# Không có quyền trên payments-kek (identities.md §3: order-svc → Vault payments-kek ❌).
# Credential PostgreSQL động: nhóm order_rw (SELECT/INSERT shop.orders, không đọc payments).
path "database/creds/order-svc" {
  capabilities = ["read"]
}
path "transit/sign/audit-anchor-order-svc" {
  capabilities = ["update"]
}
path "auth/token/revoke-self" {
  capabilities = ["update"]
}
