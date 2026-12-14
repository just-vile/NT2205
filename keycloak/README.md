# keycloak/ — realm nt2205 (GĐ4)

| File | Vai trò |
|---|---|
| [realm-nt2205.json](realm-nt2205.json) | Realm **nguồn**, nạp bằng `kc.sh start --import-realm` (ConfigMap `keycloak-realm`, chỉ lần đầu: realm đã có thì bỏ qua). Không có secret, khóa hay mật khẩu: khóa ký sinh lúc import, mật khẩu user demo là placeholder `${NT2205_PW_ALICE|BOB|CAROL}` thế bằng env từ Secret `security/keycloak-users` (sinh ngẫu nhiên lúc deploy). |
| [realm-nt2205.export.json](realm-nt2205.export.json) | **Export** realm đang chạy (`make realm-export`: Admin API `partial-export`, không user/credential), quét bỏ trường bí mật còn sót; danh sách trường đã bỏ ở `_sanitized`. Là bằng chứng cấu hình thực tế. |
| [realm.sh](realm.sh), [export.py](export.py) | `export` / `check` (quét mọi `keycloak/*.json`: không `-----BEGIN`, `secret`, `privateKey`, `password`/`value` thật, giá trị che `**********`). |

## Cấu hình chính

- Chỉ HTTPS 8443, TLS 1.3, chứng chỉ `pki_int` (`vault.sh tls-svc keycloak`); HTTP tắt; hostname cố định
  `https://keycloak-keycloakx-http.security.svc:8443` → issuer `…/realms/nt2205` (khớp `platform/identities/registry.yaml`).
  Không reverse proxy → `proxy.enabled=false` (không tin `Forwarded`/`X-Forwarded-*`). `sslRequired: all`.
- Khóa ký realm: `ecdsa-generated` P-256, `defaultSignatureAlgorithm: ES256` (cả access token và ID token); HMAC HS512 và
  AES-128 cho token nội bộ của Keycloak. Access token sống 300 s; refresh token xoay vòng một lần dùng.
- Client (đều public, `fullScopeAllowed: false`, không implicit, không service account):
  - `shop-web`: Authorization Code + PKCE `S256`, redirect `http://127.0.0.1:8765/callback`.
  - `shop-cli`: Resource Owner Password **chỉ cho kiểm thử tự động** trong lab (RFC 9700 khuyến nghị bỏ ROPC; xem
    [docs/GD4/README.md](../docs/GD4/README.md) §8).
- Client scope: `nt2205-basic` (mặc định: `sub`, `preferred_username`, `tenant`), tùy chọn `orders:create` (thêm
  `aud` = SPIFFE ID order-svc), `reports:read` (`aud` = report-svc), `payments:create`, `payments:read` (không `aud`:
  payment-svc không bao giờ nhận token người dùng). Scope chỉ cấp khi user có vai trò được ánh xạ (`scopeMappings`):
  `customer` → orders:create, payments:create, payments:read; `analyst` → reports:read, payments:read.
- User profile khai báo thuộc tính `tenant` (mẫu `^t-[a-z0-9-]{1,30}$`, chỉ admin xem/sửa). User demo: alice
  (customer, t-alpha), bob (customer, t-beta), carol (analyst, t-alpha). Chống dò mật khẩu bật; chính sách mật khẩu
  ≥ 16 ký tự.
