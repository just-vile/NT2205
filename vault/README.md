# vault/ — vận hành và cấu hình Vault bằng vault CLI (GĐ1, GĐ5)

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

Không có root token thường trực. Vault 2.x bắt xác thực cho `sys/generate-root` (CVE-2026-5807), nên [platform/vault/values.yaml](../platform/vault/values.yaml) đặt `enable_unauthenticated_access = ["generate-root"]`; đánh đổi ghi ở [docs/GD1/README.md](../docs/GD1/README.md).

Passphrase mã hóa mảnh: biến `NT2205_VAULT_PASS`, nếu không có thì file `~/.nt2205/vault-shares.pass` (sinh ngẫu nhiên lúc init). Nên chép passphrase vào trình quản lý mật khẩu rồi xóa file.

GĐ5 thêm `setup.sh` (JWT auth tin JWKS của SPIRE, Transit `payments-kek`/`sts-signing`/`audit-anchor`, Database engine) và `policies/*.hcl`.
