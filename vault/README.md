# vault/ — cấu hình Vault bằng script vault CLI (GĐ1, GĐ5)

`setup.sh` (chạy lại được nhiều lần): PKI Intermediate, JWT auth tin JWKS của SPIRE OIDC Discovery, Transit (`payments-kek`, `sts-signing`, `audit-anchor`), Database engine. `policies/*.hcl`: mỗi service một policy. Mảnh unseal và root token không bao giờ nằm ở đây.
