# sts (spiffe://nt2205.lab/ns/security/sa/sts) — GĐ4, Track F (+ GĐ5: điểm neo audit).
# Đăng nhập bằng JWT-SVID (auth/jwt, role sts, bound_subject = SPIFFE ID của sts, aud = "vault").
# Chỉ được KÝ bằng sts-signing và đọc khóa CÔNG KHAI của nó (dựng JWKS). Không export, không backup,
# không đổi cấu hình khóa, không dùng khóa nào khác (payments-kek → 403, AT-12).
path "transit/sign/sts-signing" {
  capabilities = ["update"]
}

path "transit/keys/sts-signing" {
  capabilities = ["read"]
}

# GĐ5: điểm neo audit — khóa Ed25519 của riêng sts.
path "transit/sign/audit-anchor-sts" {
  capabilities = ["update"]
}
path "auth/token/revoke-self" {
  capabilities = ["update"]
}
