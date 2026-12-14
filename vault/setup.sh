# vault/setup.sh — cấu hình Vault bằng vault CLI, chạy lại được nhiều lần (idempotent).
# Chạy với root token TẠM (bị thu hồi khi script kết thúc), trong pod vault-0 (sh của image vault):
#
#   bash vault/vault.sh setup          # = vault.sh root-shell < vault/setup.sh, kèm policies/*.hcl (+ bootstrap DB)
#
# GĐ4 (Track F): Transit + khóa ký sts-signing; JWT auth tin JWT-SVID của SPIRE (JWKS từ OIDC Discovery
# Provider qua HTTPS, CA = Root offline); role sts.
# GĐ5 (Track H):
#   * Transit payments-kek (AES-256-GCM96, derived = khóa con HKDF theo context bản ghi, không export, không xóa)
#   * Transit audit-anchor-<service> (Ed25519, không export) — mỗi service một khóa ký điểm neo audit
#   * JWT role cho CẢ 5 service: bound_subject = đúng SPIFFE ID, aud "vault", token 10 phút, chỉ policy cùng tên
#   * Database engine: kết nối PostgreSQL (TLS verify-full, CA = Root offline), vault_admin xoay mật khẩu ngay
#     (rotate-root), password policy 32 ký tự, 3 role động (lease 15 phút, tối đa 1 giờ)
#   * Audit device của Vault ghi ra stdout → Alloy → Loki (mọi request kể cả 403 của report-svc, AT-12)
#
# vault.sh đặt các file vào /tmp/nt2205-policies/*.hcl và (nếu bootstrap DB) /tmp/nt2205-db/ trước khi chạy:
#   /tmp/nt2205-db/bootstrap   mật khẩu tạm của vault_admin (vừa ALTER ROLE trên PostgreSQL), xóa ngay sau khi dùng
#   /tmp/nt2205-db/*.sql       câu lệnh tạo/thu hồi user động

TD=nt2205.lab
OIDC=https://spire-spiffe-oidc-discovery-provider.spire-server.svc
ISSUER=https://oidc-discovery.nt2205.lab
CA=/vault/userconfig/vault-tls/ca.crt
SERVICES="order-svc payment-svc report-svc sts gateway"
spiffe_id() {  # service → SPIFFE ID (registry.yaml)
  case $1 in
    sts) echo "spiffe://$TD/ns/security/sa/sts" ;;
    gateway) echo "spiffe://$TD/ns/edge/sa/gateway" ;;
    *) echo "spiffe://$TD/ns/shop/sa/$1" ;;
  esac
}

# ---- Audit device (GĐ5): JSON một dòng ra stdout của vault-0. Giá trị nhạy cảm (token, mật khẩu, plaintext,
# ciphertext) được HMAC-SHA256 bằng khóa riêng của device (log_raw=false) — log không chứa bí mật.
if ! vault audit list -format=json 2>/dev/null | grep -q '"stdout/"'; then
  vault audit enable -path=stdout -description="nt2205: audit JSON -> stdout -> Loki" file file_path=stdout log_raw=false >/dev/null \
    || echo "CẢNH BÁO: không bật được audit device stdout"
fi

# ---- Transit
vault secrets list -format=json | grep -q '"transit/"' \
  || vault secrets enable -path=transit -description="nt2205: khoa ky/KEK khong xuat duoc" transit

# Khóa ký token ủy quyền: ECDSA P-256 (ES256), không export, không backup bản rõ, không xóa được.
vault read transit/keys/sts-signing >/dev/null 2>&1 \
  || vault write -f transit/keys/sts-signing type=ecdsa-p256 exportable=false allow_plaintext_backup=false >/dev/null
vault write transit/keys/sts-signing/config deletion_allowed=false auto_rotate_period=0 >/dev/null

# KEK dữ liệu thanh toán (M11): AES-256-GCM96, derived (HKDF-SHA256 theo context = "nt2205/payments/v1|tenant|
# payment_id"). Đã kiểm: transit/rewrap KHÔNG nhận associated_data nhưng nhận context của khóa derived → ràng buộc
# ngữ cảnh ở lớp bọc mà vẫn rewrap được không lộ DEK. Xoay bằng `make rotate-kek` (vault.sh rotate-kek).
vault read transit/keys/payments-kek >/dev/null 2>&1 \
  || vault write transit/keys/payments-kek type=aes256-gcm96 derived=true exportable=false allow_plaintext_backup=false >/dev/null
vault write transit/keys/payments-kek/config deletion_allowed=false auto_rotate_period=0 >/dev/null

# Khóa ký điểm neo audit (M12): Ed25519, mỗi service một khóa (CR-10 tách khóa theo service: service bị chiếm
# không ký được điểm neo của service khác).
for s in $SERVICES; do
  vault read "transit/keys/audit-anchor-$s" >/dev/null 2>&1 \
    || vault write "transit/keys/audit-anchor-$s" type=ed25519 exportable=false allow_plaintext_backup=false >/dev/null
  vault write "transit/keys/audit-anchor-$s/config" deletion_allowed=false >/dev/null
done

# ---- JWT auth: workload đăng nhập Vault bằng JWT-SVID (aud = "vault"), không secret tĩnh.
# Vault tải JWKS từ OIDC Discovery Provider của SPIRE (chứng chỉ do SPIRE cấp, chain về Root offline,
# tin bằng ca.crt của listener Vault = Root offline). Không dùng oidc_discovery_url vì `issuer` trong
# discovery (oidc-discovery.nt2205.lab) khác tên Service nội bộ.
vault auth list -format=json | grep -q '"jwt/"' \
  || vault auth enable -path=jwt -description="JWT-SVID cua SPIRE (nt2205.lab)" jwt
# GĐ5 audit: tên role (request) và thông báo lỗi đăng nhập (response) không bí mật → ghi rõ trong audit device để
# biết AI bị từ chối và VÌ SAO (jwt vẫn bị HMAC).
vault auth tune -audit-non-hmac-request-keys=role -audit-non-hmac-response-keys=error jwt/ >/dev/null
vault write auth/jwt/config \
  jwks_url="$OIDC/keys" jwks_ca_pem=@$CA \
  bound_issuer="$ISSUER" jwt_supported_algs=ES256 >/dev/null

for f in /tmp/nt2205-policies/*.hcl; do
  vault policy write "$(basename "$f" .hcl)" "$f" >/dev/null
done

# Role mỗi service: đúng một SPIFFE ID (bound_subject), token Vault 10 phút không gia hạn, không policy default,
# chỉ policy cùng tên (vault/policies/<service>.hcl).
for s in $SERVICES; do
  vault write "auth/jwt/role/$s" role_type=jwt user_claim=sub \
    bound_audiences=vault bound_subject="$(spiffe_id "$s")" \
    clock_skew_leeway=30 expiration_leeway=30 not_before_leeway=30 \
    token_policies="$s" token_ttl=10m token_max_ttl=10m token_no_default_policy=true token_type=service >/dev/null
done

# ---- Database engine (M14): credential PostgreSQL động
vault secrets list -format=json | grep -q '"database/"' \
  || vault secrets enable -path=database -description="nt2205: PostgreSQL credential dong" database
vault secrets tune -default-lease-ttl=15m -max-lease-ttl=1h database >/dev/null
cat > /tmp/nt2205-pwpolicy.hcl <<'HCL'
length = 32
rule "charset" {
  charset = "abcdefghijklmnopqrstuvwxyz"
  min-chars = 1
}
rule "charset" {
  charset = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
  min-chars = 1
}
rule "charset" {
  charset = "0123456789"
  min-chars = 1
}
HCL
vault write sys/policies/password/nt2205-db policy=@/tmp/nt2205-pwpolicy.hcl >/dev/null
rm -f /tmp/nt2205-pwpolicy.hcl
if [ -s /tmp/nt2205-db/bootstrap ]; then
  # Kết nối: TLS verify-full tới pg-rw.data.svc, chứng chỉ server do pki_int cấp, CA = Root offline.
  vault write database/config/shop-pg plugin_name=postgresql-database-plugin \
    connection_url='postgresql://{{username}}:{{password}}@pg-rw.data.svc:5432/shop?sslmode=verify-full' \
    tls_ca=@$CA username=vault_admin password=@/tmp/nt2205-db/bootstrap password_policy=nt2205-db \
    username_template='{{ printf "v-%s-%s-%s" .RoleName (random 8) (unix_time) | lowercase }}' \
    allowed_roles="order-svc,payment-svc,report-svc" max_open_connections=4 verify_connection=true >/dev/null
  rm -f /tmp/nt2205-db/bootstrap
  # Xoay ngay mật khẩu vault_admin: từ đây chỉ Vault biết (mật khẩu bootstrap vô hiệu).
  vault write -f database/rotate-root/shop-pg >/dev/null
  echo "database/config/shop-pg: đã cấu hình, rotate-root xong (mật khẩu bootstrap vô hiệu)"
fi
if vault read database/config/shop-pg >/dev/null 2>&1; then
  for pair in order-svc:order_rw payment-svc:payment_rw report-svc:report_ro; do
    s=${pair%%:*}; grp=${pair#*:}
    printf '%s\n' "CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}' INHERIT NOCREATEDB NOCREATEROLE NOREPLICATION CONNECTION LIMIT 8 IN ROLE $grp;" \
      > /tmp/nt2205-create.sql
    vault write "database/roles/$s" db_name=shop-pg default_ttl=15m max_ttl=1h \
      creation_statements=@/tmp/nt2205-create.sql revocation_statements=@/tmp/nt2205-db/revoke.sql \
      renew_statements=@/tmp/nt2205-db/renew.sql >/dev/null
  done
  rm -f /tmp/nt2205-create.sql
fi

# ---- in trạng thái (không có bí mật)
echo "== audit devices"; vault audit list
echo "== transit keys"
for k in sts-signing payments-kek $(for s in $SERVICES; do echo "audit-anchor-$s"; done); do
  printf '%s ' "$k"
  vault read -format=json "transit/keys/$k" | grep -E '"(type|derived|exportable|allow_plaintext_backup|deletion_allowed|latest_version|min_decryption_version)"' | tr -d '\n ' ; echo
done
echo "== auth/jwt/config"
vault read -format=json auth/jwt/config | grep -E '"(jwks_url|bound_issuer|jwt_supported_algs)"' -A1 | grep -v '^--'
for s in $SERVICES; do
  echo "== auth/jwt/role/$s"
  vault read -format=json "auth/jwt/role/$s" | grep -E '"(bound_subject|token_ttl|token_no_default_policy)"' | tr -d '\n ' ; echo
  vault read -format=json "auth/jwt/role/$s" | grep -A2 -E '"(bound_audiences|token_policies)"' | tr -d '\n ' ; echo
done
echo "== database"
vault read -format=json database/config/shop-pg 2>/dev/null | grep -E '"(connection_url|username|password_policy|allowed_roles|verify_connection)"' -A3 | grep -v -- '--' | tr -d '\n' | sed 's/  */ /g'; echo
for s in order-svc payment-svc report-svc; do
  vault read -format=json "database/roles/$s" 2>/dev/null | grep -E '"(default_ttl|max_ttl|creation_statements)"' -A1 | tr -d '\n' | sed 's/  */ /g'; echo
done
for s in $SERVICES; do echo "== policy $s"; vault policy read "$s"; done
