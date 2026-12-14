# pki/ — Root CA offline (GĐ1)

Thiết kế: [docs/GD0/07-crypto-design.md](../docs/GD0/07-crypto-design.md) M1–M2. Chỉ chạy trên laptop, không bao giờ trên AWS.

| File | Nội dung |
|---|---|
| [root-ca.sh](root-ca.sh) | `init` (token SoftHSM2 + khóa ECDSA P-384 sinh trong token + chứng chỉ Root tự ký qua PKCS#11), `sign <csr> <crt>` (ký Intermediate), `show`, `verify` |
| [openssl.cnf](openssl.cnf) | Extension `v3_root` (M1) và `v3_intermediate` (M2: `pathlen:1`, `nameConstraints=critical,permitted;URI:nt2205.lab`) |
| `certs/root-ca.crt` | Chứng chỉ Root (công khai, commit) |
| `certs/vault-intermediate.crt` | Intermediate của Vault PKI do Root ký (công khai, commit) |
| `out/` | CSR, leaf thử, chain tải từ Vault (sinh ra khi chạy, `.gitignore` chặn) |

Trạng thái bí mật nằm ngoài repo, trong `~/.nt2205/` của WSL (quyền 0700): `tokens/` (token SoftHSM2), `root-ca.pin`, `so.pin`, `issued/` (bản sao mọi chứng chỉ Root đã ký).

```bash
make pki-root            # Windows: wsl -d Ubuntu -e bash pki/root-ca.sh init
make pki-show            # khóa private phải có: sensitive, always sensitive, never extractable
make pki-intermediate    # bash vault/vault.sh pki: CSR trong Vault → Root ký → nạp chain → openssl verify
make pki-verify
```

Yêu cầu (WSL Ubuntu 22.04 hoặc Linux): `sudo apt-get install softhsm2 opensc libengine-pkcs11-openssl`. OpenSSL dùng khóa trong token qua engine `pkcs11` (libp11); PIN đưa vào bằng `-passin file:` nên không nằm trong argv.
