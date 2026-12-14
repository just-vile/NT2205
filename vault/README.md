# vault/ — vận hành và cấu hình Vault bằng vault CLI (GĐ1, GĐ4, GĐ5)

[vault.sh](vault.sh) chạy trên laptop, nói chuyện với `vault-0` qua `ssh cp-01` + `kubectl exec -i` (mọi bí mật đi qua stdin):

| Lệnh | Việc |
|---|---|
| `make vault-init` | `operator init` Shamir 5/3; mỗi mảnh mã hóa riêng (AES-256-CBC, PBKDF2-SHA256 600 000 vòng) vào `~/.nt2205/vault/unseal-N.enc` trên laptop; unseal; thu hồi root token ban đầu |
| `make unseal` | Unseal bằng 3/5 mảnh (sau mỗi lần `lab-up`) |
| `make pki-intermediate` | `pki_int`: CSR (khóa EC P-256 `internal`) → Root offline ký → `set-signed` → URL CRL/AIA → leaf thử name constraints → `openssl verify` |
| `bash vault/vault.sh root-shell < x.sh` | Chạy script vault CLI với root token **tạm** (generate-root bằng 3 mảnh + OTP do Vault sinh, giải mã trên laptop), token tự thu hồi khi script kết thúc |
| `bash vault/vault.sh revoke-roots` | Thu hồi mọi root token còn sót |
| `make vault-tls` (GĐ2) | Role `pki_int/roles/vault-server` → chứng chỉ server EC P-256 90 ngày → Secret `vault-tls` → listener TLS 1.3 → khởi động lại `vault-0` và unseal |
| `make vault-spire` (GĐ2) | Kubernetes auth + role `spire-server` (SA `spire-server/spire-server`, audience `vault`, token 15 phút, không policy `default`) + policy [policies/spire-upstream.hcl](policies/spire-upstream.hcl) |
| `bash vault/vault.sh setup` (GĐ4) | Chạy [setup.sh](setup.sh) bằng root token tạm (idempotent): Transit `sts-signing` (ECDSA P-256, `exportable=false`, không backup plaintext, không cho xóa); JWT auth tin JWKS của SPIRE OIDC (CA = Root nt2205, chỉ ES256); role `sts` (`bound_subject` = SPIFFE ID sts, `bound_audiences` = `vault`, token 10 phút, không policy `default`) + policy [policies/sts.hcl](policies/sts.hcl) (chỉ `transit/sign/sts-signing` và đọc khóa công khai) |
| `bash vault/vault.sh tls-svc opa keycloak gateway` (GĐ4) | Role `pki_int/roles/<x>-server` → chứng chỉ server EC P-256 90 ngày cho OPA (`security/opa-tls`), Keycloak (`security/keycloak-tls`), listener client ngoài của gateway (`edge/gateway-edge-tls`); `ca.crt` = Root offline |

Không có root token thường trực. Vault 2.x bắt xác thực cho `sys/generate-root` (CVE-2026-5807), nên [platform/vault/values.yaml](../platform/vault/values.yaml) đặt `enable_unauthenticated_access = ["generate-root"]`; đánh đổi ghi ở [docs/GD1/README.md](../docs/GD1/README.md).

Passphrase mã hóa mảnh: biến `NT2205_VAULT_PASS`, nếu không có thì file `~/.nt2205/vault-shares.pass` (sinh ngẫu nhiên lúc init). Nên chép passphrase vào trình quản lý mật khẩu rồi xóa file.

GĐ4 tạo `setup.sh` với JWT auth + Transit `sts-signing`; GĐ5 bổ sung các lệnh dưới đây và [docs/GD5/README.md](../docs/GD5/README.md) §3.

| Lệnh (GĐ5) | Việc |
|---|---|
| `bash vault/vault.sh setup` | Thêm vào setup.sh (vẫn idempotent): JWT role cho 5 service (`bound_subject` = SPIFFE ID, aud `vault`, token 10 phút, không policy `default`) + [policies/](policies/) tương ứng; tune `jwt/` để audit ghi rõ `role` và `error`; Transit `payments-kek` (aes256-gcm96, `derived=true`, không export/backup/xóa); `audit-anchor-<svc>` (Ed25519, mỗi service một khóa); Database engine `shop-pg` (verify-full, `vault_admin` → `rotate-root`, password policy `nt2205-db`, role `payment-svc`/`order-svc`/`report-svc` 15 phút / tối đa 1 giờ, `VALID UNTIL` + nhóm quyền); audit device `stdout` → Loki |
| `bash vault/vault.sh tls-svc postgres` | Chứng chỉ server pki_int cho PostgreSQL (`data/pg-server-tls`, CN `pg-rw.data.svc`) |
| `bash vault/vault.sh rotate-kek` | `transit/keys/payments-kek/rotate` (dùng trong `make rotate-kek`, sau đó Job rewrap) |
| `bash vault/vault.sh rotate-kek retire` | `min_decryption_version = min_encryption_version = latest`: wDEK của phiên bản cũ không còn giải được |
| `bash vault/vault.sh kek-status` | Phiên bản hiện tại, min_decryption/encryption của `payments-kek` |
| `bash vault/vault.sh anchor-keys <file>` | Xuất khóa công khai `audit-anchor-*` (JSON) để kiểm điểm neo audit ngoài Vault |
| `bash vault/vault.sh lease-revoke <role>` | `vault lease revoke -prefix database/creds/<role>` (vd. `payment-svc`) — mô phỏng lộ credential |
