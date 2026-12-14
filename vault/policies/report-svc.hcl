# report-svc (spiffe://nt2205.lab/ns/shop/sa/report-svc) — GĐ5, đối chứng least privilege.
# KHÔNG có bất kỳ quyền nào trên transit/*/payments-kek → mọi lệnh encrypt/decrypt/rewrap trả 403 (AT-12).
# Credential PostgreSQL động: nhóm report_ro (chỉ SELECT view tổng hợp shop.payments_daily, shop.orders_daily).
path "database/creds/report-svc" {
  capabilities = ["read"]
}
path "transit/sign/audit-anchor-report-svc" {
  capabilities = ["update"]
}
path "auth/token/revoke-self" {
  capabilities = ["update"]
}
