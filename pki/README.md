# pki/ — Root CA offline (GĐ1)

Script khởi tạo token SoftHSM2, sinh khóa Root ECDSA P-384 không xuất được, tự ký Root qua PKCS#11 provider của OpenSSL 3, và ký CSR Intermediate của Vault với `pathlen:1` + `nameConstraints=critical,permitted;URI:nt2205.lab`.

Chỉ chạy trên laptop. Khóa, token, PIN và chứng chỉ sinh ra nằm trong `pki/out/` và `pki/tokens/` (bị `.gitignore` chặn). Thiết kế: [docs/GD0/07-crypto-design.md](../docs/GD0/07-crypto-design.md) M1–M2.
