# payment-svc (spiffe://nt2205.lab/ns/shop/sa/payment-svc) — GĐ5, Track H.
# Đăng nhập bằng JWT-SVID (auth/jwt, role payment-svc: bound_subject = SPIFFE ID payment-svc, aud "vault", token 10 phút).
# Là service DUY NHẤT dùng được payments-kek (SR-10, AT-12): bọc/giải bọc DEK và bọc lại khi xoay KEK.
# Không rotate/config/export/backup/xóa khóa (việc của quản trị, vault.sh rotate-kek). Khóa derived: mọi lệnh phải
# kèm `context` = ngữ cảnh bản ghi.
path "transit/encrypt/payments-kek" {
  capabilities = ["update"]
}
path "transit/decrypt/payments-kek" {
  capabilities = ["update"]
}
path "transit/rewrap/payments-kek" {
  capabilities = ["update"]
}
# Metadata (latest_version, min_decryption_version) — không có vật liệu khóa (exportable=false).
path "transit/keys/payments-kek" {
  capabilities = ["read"]
}

# Credential PostgreSQL động: nhóm payment_rw (SELECT/INSERT shop.payments, UPDATE cột wdek/kek_version).
path "database/creds/payment-svc" {
  capabilities = ["read"]
}

# Điểm neo audit: ký bằng khóa Ed25519 của RIÊNG payment-svc.
path "transit/sign/audit-anchor-payment-svc" {
  capabilities = ["update"]
}

# Thu hồi token của chính mình khi tắt (lease DB con bị thu hồi theo). Không có policy default.
path "auth/token/revoke-self" {
  capabilities = ["update"]
}
