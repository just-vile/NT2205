# SPIRE Server (UpstreamAuthority "vault"): chỉ được xin pki_int ký CSR CA của SPIRE.
# Gắn với role Kubernetes auth `spire-server` (SA spire-server/spire-server, audience "vault").
# Không có quyền issue leaf, đọc/sửa cấu hình PKI, hay bất kỳ engine nào khác.
path "pki_int/root/sign-intermediate" {
  capabilities = ["update"]
}
