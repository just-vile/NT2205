# Pha 7 — Cryptographic Design & Mechanisms (bản AWS EC2)

Phiên bản: GĐ0, 08/12/2026. Mỗi cơ chế dưới đây truy về một CR trong [06-crypto-req.md](06-crypto-req.md). Kiến trúc đặt khóa ở đâu nằm trong [05-architecture.md](05-architecture.md).

## 1. Bảng cơ chế và tham số

| # | Mục đích | Cơ chế | Thuật toán / tham số | Độ dài khóa / mức an toàn | TTL / crypto-period | Thư viện / thành phần | CR |
|---|---|---|---|---|---|---|---|
| M1 | Trust anchor | Chứng chỉ Root tự ký | ECDSA P-384, `ecdsa-with-SHA384`; `basicConstraints=critical,CA:TRUE`; `keyUsage=critical,keyCertSign,cRLSign` | 384 bit (~192 bit) | 10 năm | OpenSSL 3 + pkcs11-provider + SoftHSM2 | CR-03, CR-13 |
| M2 | Intermediate | Root ký CSR của Vault | ECDSA P-256; `pathlen:1`; `nameConstraints=critical,permitted;URI:nt2205.lab` | 256 bit (~128 bit) | 1 năm | Vault PKI (khóa `internal`) | CR-03, CR-13 |
| M3 | CA ký SVID | Vault ký CA của SPIRE | ECDSA P-256 (`ca_key_type = "ec-p256"`); `pathlen:0` | ~128 bit | 24 giờ | SPIRE Server, `KeyManager "memory"` | CR-03, CR-11 |
| M4 | Danh tính transport | X.509-SVID | ECDSA P-256 (`workload_x509_svid_key_type = "ec-p256"`), ký `ecdsa-with-SHA256`; đúng 1 URI SAN | ~128 bit | 1 giờ, xoay ở 30 phút | SPIRE Agent | CR-03, CR-04, CR-11 |
| M5 | Kênh S2S | mTLS TLS 1.3 | Suite: `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`; nhóm: X25519, secp256r1; chữ ký: `ecdsa_secp256r1_sha256` | ~128 bit, PFS | Theo phiên | Python `ssl` (OpenSSL 3) trong `trustkit` | CR-01, CR-02 |
| M6 | Token workload | JWT-SVID | JWS ES256 (`jwt_key_type = "ec-p256"`); claim `sub`, `aud` (một giá trị), `exp`, `iat`; header `kid` | ~128 bit | 5 phút | SPIRE; xác minh bằng Workload API hoặc JWKS của OIDC Discovery | CR-05 |
| M7 | PoP lớp ứng dụng | HTTP Message Signatures (RFC 9421) | `ecdsa-p256-sha256` bằng khóa X.509-SVID của bên gọi; `created`, `expires = created + 60 s`, `nonce` 128 bit; `keyid` = `x5t#S256` của SVID | ~128 bit | Mỗi request | `http-message-signatures` + `cryptography` | CR-06 |
| M8 | Toàn vẹn body | Content-Digest (RFC 9530) | `sha-256` | 128 bit chống va chạm | Mỗi request | `hashlib` | CR-07 |
| M9 | Token ủy quyền | JWT do STS phát (RFC 8693) | JWS ES256, ký bằng Transit `sts-signing` (`ecdsa-p256`, `marshaling_algorithm=jws`); `cnf.x5t#S256` (RFC 8705) | ~128 bit | 2 phút | STS Python + Vault Transit | CR-05, CR-08 |
| M10 | Token người dùng | OIDC access token | JWS ES256 (khóa realm EC P-256) | ~128 bit | 5 phút | Keycloak 26.2+ | CR-05 |
| M11 | Mã hóa dữ liệu | Envelope encryption | DEK: AES-256-GCM, nonce 96 bit ngẫu nhiên, tag 128 bit, AAD = `nt2205/payments/v1|<tenant>|<payment_id>`; KEK: Transit `payments-kek` (`aes256-gcm96`) | 256 bit | DEK: mỗi bản ghi; KEK: theo `make rotate-kek` | `cryptography` AESGCM + Vault Transit | CR-09, CR-10, CR-11 |
| M12 | Audit chống sửa | Chuỗi băm + điểm neo ký | `h_i = SHA-256(h_{i-1} ‖ JCS(record_i))`; điểm neo mỗi 100 bản ghi hoặc 60 s, ký Ed25519 bằng Transit `audit-anchor` | 128 bit | Liên tục | `hashlib`, JCS (RFC 8785), Vault Transit | CR-12 |
| M13 | Khóa gốc Vault | Shamir secret sharing | 5 mảnh, ngưỡng 3 | An toàn thông tin | Rekey khi nghi lộ | Vault | CR-15 |
| M14 | Credential DB | Vault Database engine | Mật khẩu ngẫu nhiên do Vault sinh (policy độ dài 32, CSPRNG); kết nối PostgreSQL qua TLS | — | Lease 15 phút, tối đa 1 giờ | Vault | CR-04, CR-14 |
| M15 | Ngẫu nhiên | CSPRNG hệ điều hành | `os.urandom` / `secrets` / `AESGCM.generate_key` | — | — | Python | CR-14 |
| M16 | (O) Liên miền | SPIFFE federation | Bundle `partner.lab` pin tường minh qua `federatesWith` / bundle endpoint `https_spiffe` | — | Theo bundle | SPIRE | CR-16 |
| M17 | (O) Hậu lượng tử | TLS 1.3 hybrid KEM | Nhóm `X25519MLKEM768` (X25519 + ML-KEM-768, FIPS 203) tại gateway | Lai | Theo phiên | OpenSSL 3.5+ | CR-17 |

Ngoài ra (hạ tầng, ngoài phạm vi mật mã của đồ án): SSH Ed25519 cho quản trị, EBS mã hóa bằng khóa AWS-managed.

## 2. Cây khóa

```mermaid
flowchart TD
  R["Root CA — ECDSA P-384<br/>SoftHSM2 trên laptop, 10 năm"] -->|"ký, pathlen:1, nameConstraints URI:nt2205.lab"| I["Vault PKI Intermediate — P-256, 1 năm"]
  I -->|"ký, pathlen:0"| S["CA của SPIRE — P-256, 24h, chỉ trong RAM"]
  S -->|"ký"| X1["X.509-SVID order-svc — P-256, 1h"]
  S -->|"ký"| X2["X.509-SVID payment-svc"]
  S -->|"ký"| X3["X.509-SVID report-svc / sts / gateway"]
  SJ["Khóa ký JWT-SVID — P-256, SPIRE"] --> J["JWT-SVID — 5 phút"]

  U["Khóa gốc Vault"] -->|"Shamir 3/5"| SH["5 mảnh unseal — laptop"]
  U --> B["Barrier key — mã hóa storage Vault"]
  B --> K1["payments-kek — AES-256-GCM, có version"]
  B --> K2["sts-signing — ECDSA P-256"]
  B --> K3["audit-anchor — Ed25519"]
  B --> I
  K1 -->|"wrap"| D["DEK mỗi bản ghi — AES-256-GCM"]
  D -->|"mã hóa + AAD"| P[("payments")]
  K2 -->|"ký"| T["Token ủy quyền — 2 phút"]
  X1 -. "cnf x5t#S256" .-> T
  K3 -->|"ký điểm neo"| A["Chuỗi băm audit"]
```

Không có khóa nào được dẫn xuất từ khóa khác bằng KDF: mỗi khóa sinh độc lập từ CSPRNG ở đúng nơi nó được dùng. Tách khóa (CR-10) đạt được bằng cách mỗi mục đích một khóa riêng, mỗi service một danh tính riêng; Vault policy ràng buộc ai được dùng khóa nào.

## 3. Đặc tả chi tiết từng cơ chế

### 3.1 mTLS (M5) — kiểm tra bắt buộc trong `trustkit`

1. `ssl.SSLContext(PROTOCOL_TLS_CLIENT/SERVER)`, `minimum_version = TLSv1_3`, `verify_mode = CERT_REQUIRED` ở cả hai phía.
2. Trust store **chỉ** chứa bundle `nt2205.lab` lấy từ Workload API; không gọi `load_default_certs()`.
3. `check_hostname = False` (SPIFFE không dùng DNS SAN). Ngay sau handshake, trước khi đọc/ghi byte ứng dụng: lấy chứng chỉ peer, yêu cầu đúng một URI SAN, so khớp **chính xác** với SPIFFE ID mong đợi (client: theo route; server: theo `allowed_callers`). Sai → đóng kết nối, ghi D3 với lý do.
4. Khi SVID xoay vòng (30 phút), tạo `SSLContext` mới từ SVID mới cho kết nối mới; kết nối cũ đóng tự nhiên.
5. Giới hạn đã biết: Python `ssl` không có callback kiểm tra trong lúc handshake, nên handshake với peer sai ID vẫn hoàn tất trước khi bị đóng. Không có dữ liệu ứng dụng nào được xử lý; ghi nhận trong phân tích Pha 8.

### 3.2 JWT-SVID và token (M6, M9, M10) — quy tắc xác minh chung

- Danh sách thuật toán cho phép: chỉ `ES256`. Từ chối `none`, `HS*`, `RS*`.
- Khóa lấy theo `kid` từ JWKS tin cậy cấu hình sẵn (SPIRE OIDC Discovery / STS JWKS / Keycloak realm); không lấy khóa từ header `jwk`/`x5u` của token.
- `aud` phải chứa đúng định danh của bên nhận; với JWT-SVID là SPIFFE ID của bên nhận hoặc `vault`.
- `exp` bắt buộc; dung sai đồng hồ 30 s; TTL thực tế ≤ giá trị ở §1.
- `iss` khớp issuer cấu hình.

### 3.3 Chữ ký request RFC 9421 (M7, M8)

Header bên gọi gửi:

```
Content-Digest: sha-256=:<base64(SHA-256(body))>:
Workload-Identity: <JWT-SVID, aud = SPIFFE ID bên nhận>
Workload-Certificate: :<base64(DER của X.509-SVID leaf)>:
Authorization: Bearer <token ủy quyền của STS>      (khi hành động thay người dùng)
Signature-Input: wsig=("@method" "@target-uri" "content-digest" "content-type" "workload-identity" "workload-certificate" "authorization");created=…;expires=…;nonce="…";keyid="<x5t#S256>";alg="ecdsa-p256-sha256"
Signature: wsig=:<base64(chữ ký)>:
```

Bên nhận, theo thứ tự, từ chối ở bước đầu tiên thất bại:

1. `Workload-Certificate`: chain về bundle `nt2205.lab`, còn hạn, đúng một URI SAN thuộc `allowed_callers`.
2. `keyid` = `x5t#S256` của chứng chỉ đó.
3. Chữ ký hợp lệ trên signature base, đủ các thành phần bắt buộc ở trên.
4. `created` trong ±30 s, `expires` chưa qua; `nonce` chưa thấy trong bộ nhớ đệm 90 s (theo `keyid`) rồi ghi nonce lại.
5. `Content-Digest` khớp body nhận được.
6. JWT-SVID hợp lệ (§3.2), `aud` = chính mình, `sub` = URI SAN của `Workload-Certificate`. Bước này gắn bearer token với khóa: JWT-SVID đánh cắp mà không có khóa bí mật của SVID thì vô dụng (AT-06).

Đây là hiện thực tối giản theo tinh thần draft IETF WIMSE HTTP-Signature (Internet-Draft, chưa phải RFC); báo cáo ghi rõ là hướng nghiên cứu, không phải chuẩn chính thức.

### 3.4 Token ủy quyền (M9)

Yêu cầu tới STS (`POST /token`, RFC 8693) qua mTLS:

- `subject_token` = access token Keycloak của người dùng (`aud` gồm `order-svc`).
- `actor_token` = JWT-SVID của order-svc (`aud` = SPIFFE ID của sts); `sub` phải trùng peer mTLS.
- `audience` = SPIFFE ID của payment-svc, `scope` = scope yêu cầu.

STS kiểm tra: hai token hợp lệ; cặp (actor, audience) có trong bảng ủy quyền; `scope_out = scope_req ∩ scope_subject ∩ scope_allowed(actor, audience)` và **từ chối** (không âm thầm cắt) khi `scope_req ⊄ scope_subject` (AT-11). Token phát ra:

```json
{ "iss": "spiffe://nt2205.lab/ns/security/sa/sts",
  "sub": "<keycloak sub>",
  "act": { "sub": "spiffe://nt2205.lab/ns/shop/sa/order-svc" },
  "aud": "spiffe://nt2205.lab/ns/shop/sa/payment-svc",
  "scope": "payments:create",
  "tenant": "<tenant>",
  "iat": 0, "exp": 120, "jti": "<128 bit ngẫu nhiên>",
  "cnf": { "x5t#S256": "<thumbprint X.509-SVID của order-svc>" } }
```

Ký: STS gửi signing input `base64url(header).base64url(payload)` tới `transit/sign/sts-signing` với `marshaling_algorithm=jws`, nhận chữ ký dạng JWS. payment-svc kiểm tra như §3.2, cộng thêm: `cnf.x5t#S256` khớp chứng chỉ của peer mTLS (đường trực tiếp) hoặc `Workload-Certificate` (đường proxy); `jti` chưa dùng.

### 3.5 Envelope encryption (M11)

Ghi bản ghi:

```
DEK   ← AESGCM.generate_key(256)                  # CSPRNG
nonce ← os.urandom(12)
aad   ← "nt2205/payments/v1|" + tenant + "|" + payment_id
ct    ← AES-256-GCM(DEK, nonce, plaintext, aad)    # ct gồm tag 128 bit
wdek  ← Vault transit/encrypt/payments-kek(DEK)    # "vault:v<n>:…", có version KEK
lưu   {alg:"A256GCM", nonce, ct, wdek, kek_version:n, aad_version:"v1"}
xóa DEK khỏi bộ nhớ ngay khi xong (giới hạn của Python: chỉ hạn chế, không bảo đảm zeroize)
```

- Mỗi bản ghi một DEK mới, nên với một khóa chỉ có một lần mã hóa: nonce ngẫu nhiên 96 bit không có rủi ro lặp; không tiến gần giới hạn 2^32 thông điệp/khóa của GCM với nonce ngẫu nhiên.
- AAD gắn ciphertext với `tenant` và `payment_id`: hoán đổi ciphertext giữa hai bản ghi làm giải mã thất bại (test ở GĐ5).
- Xoay KEK: `transit/keys/payments-kek/rotate` → `transit/rewrap` (DEK không lộ ra ứng dụng) → nâng `min_decryption_version`.
- Ràng buộc ngữ cảnh ở lớp wrap: nếu phiên bản Vault đã cài hỗ trợ tham số `associated_data` của Transit cho khóa AEAD thì truyền cùng AAD; nếu không, ràng buộc chỉ nằm ở lớp DEK. Kiểm chứng ở GĐ5 và ghi kết quả.
- Phương án thay thế: `transit/datakey/plaintext` (Vault sinh DEK). Không chọn vì muốn DEK sinh tại service và lộ rõ nonce/AAD trong code.

### 3.6 Audit chống sửa (M12)

- Mỗi service giữ một chuỗi riêng: `h_0 = SHA-256("nt2205-audit-v1" ‖ service_id ‖ boot_id)`.
- Bản ghi JSON (trường: `ts`, `trace_id`, `spiffe_id`, `svid_serial`, `subject`, `actor`, `resource`, `action`, `decision`, `reason`, `policy_version`, `key_name`, `key_version`, `seq`) được chuẩn hóa JCS (RFC 8785); `h_i = SHA-256(h_{i-1} ‖ JCS(record_i))`; bản ghi mang `seq`, `prev_hash`, `hash`.
- Điểm neo `{service_id, seq, h_i, ts}` ký Ed25519 bằng Transit `audit-anchor` mỗi 100 bản ghi hoặc 60 s, đẩy về Loki theo luồng riêng.
- Bộ kiểm tra tính lại chuỗi từ Loki: sửa, xóa hoặc chèn một bản ghi làm lệch hash từ vị trí đó trở đi; cắt đuôi bị phát hiện ở điểm neo kế tiếp.
- Giới hạn: service bị chiếm có thể ghi bản ghi sai ngay từ đầu (chuỗi băm chỉ chống sửa *sau khi* ghi).

## 4. Kết hợp primitive và tách khóa

| Kết hợp | Rủi ro nếu sai | Cách xử lý |
|---|---|---|
| X.509-SVID dùng cho cả TLS và RFC 9421 | Một khóa hai giao thức | Signature base của RFC 9421 có cấu trúc riêng, không thể trùng transcript TLS 1.3 (TLS 1.3 ký kèm chuỗi ngữ cảnh 64 byte 0x20 + nhãn); chấp nhận và ghi rõ. Phương án chặt hơn: khóa ký riêng, nhưng SPIRE chưa cấp |
| JWT-SVID (bearer) + RFC 9421 | Replay bearer | JWT chỉ được chấp nhận khi `sub` khớp chứng chỉ ký request (§3.3 bước 6) |
| Token ủy quyền + mTLS | Token bị đánh cắp | `cnf.x5t#S256` buộc bên trình token phải có khóa của order-svc |
| AES-GCM + Transit | DEK bị wrap bằng KEK sai mục đích | KEK riêng cho payments; Vault policy theo SPIFFE ID |
| Chuỗi băm + chữ ký điểm neo | Ký từng bản ghi quá tốn | Băm mỗi bản ghi, ký theo đợt |

## 5. Lý do chọn và các phương án thay thế

| Quyết định | Chọn | Thay thế | Lý do |
|---|---|---|---|
| Thuật toán SVID | ECDSA P-256 | Ed25519; RSA-2048 | SPIRE không cấp SVID Ed25519; P-256 nhỏ và nhanh hơn RSA-2048 ở cùng mức ~112–128 bit, được TLS 1.3 và JOSE (ES256) hỗ trợ rộng |
| Thuật toán Root | ECDSA P-384 | P-256; RSA-4096 | Root sống lâu (10 năm) nên chọn mức ~192 bit; SoftHSM2 và OpenSSL hỗ trợ tốt |
| ECDSA nonce | Thư viện (OpenSSL/Vault) | — | OpenSSL 3 dùng sinh nonce an toàn; không tự viết ECDSA |
| AEAD cho dữ liệu | AES-256-GCM | ChaCha20-Poly1305; AES-GCM-SIV | Có tăng tốc AES-NI trên c7i/m7i; một lần mã hóa/DEK nên không cần khả năng chống lạm dụng nonce của GCM-SIV |
| KEK | Vault Transit | AWS KMS; khóa trong file | Tự host theo phạm vi đồ án; có version, rewrap, audit |
| PoP lớp ứng dụng | RFC 9421 + JWT-SVID | DPoP (RFC 9449); chỉ mTLS-bound token | DPoP dành cho client OAuth; RFC 9421 phủ cả body và đi qua proxy |
| Thu hồi | TTL ngắn + xóa entry | CRL/OCSP | SPIFFE không định nghĩa CRL/OCSP cho SVID; TTL 1 giờ giới hạn cửa sổ |
| Audit | Chuỗi băm + điểm neo ký | Cây Merkle / transparency log | Đủ phát hiện sửa ở quy mô lab; Merkle chỉ cần khi có bên kiểm toán ngoài |
| Ký token STS | Transit (khóa không xuất được) | Khóa PEM trong Secret Kubernetes | Không có secret tĩnh (SR-03) |

## 6. Crypto-agility và hậu lượng tử

- Mọi bản ghi mã hóa lưu `alg`, `kek_version`, `aad_version`; token có `alg`/`kid`; SPIRE chỉ cần đổi `*_key_type` để đổi thuật toán SVID.
- Mối đe dọa lượng tử: Shor phá ECDSA/ECDH. Với xác thực (chữ ký ngắn hạn), rủi ro chỉ có khi máy tính lượng tử tồn tại lúc phiên đang chạy. Với tính bí mật transport, có rủi ro thu trước–giải mã sau (T-19). Dữ liệu lưu trữ dùng AES-256 nên chỉ chịu Grover (còn ~128 bit).
- Track J (tùy chọn): bật `X25519MLKEM768` tại gateway với OpenSSL 3.5+, đo byte và độ trễ handshake. **Chỉ** tuyên bố PQC cho trao đổi khóa của đoạn đó; chuỗi PKI (Root/Intermediate/SVID) vẫn là ECDSA vì SPIRE chưa cấp chứng chỉ ML-DSA.

## 7. Ánh xạ CR → cơ chế

| CR | Cơ chế |
|---|---|
| CR-01 | M5 |
| CR-02 | M5 (§3.1), M7 bước 1 |
| CR-03 | M1–M4 |
| CR-04 | M4, M6, M9, M14, đồng bộ thời gian (cloud-init) |
| CR-05 | M6, M9, M10 (§3.2) |
| CR-06 | M7 |
| CR-07 | M8 |
| CR-08 | M9 (§3.4) |
| CR-09 | M11 |
| CR-10 | §2, §4 |
| CR-11 | M3, M4, M11 (rotate/rewrap) |
| CR-12 | M12 |
| CR-13 | M1, M2 |
| CR-14 | M15 |
| CR-15 | M13 |
| CR-16 | M16 |
| CR-17 | M17 |
