# Hướng dẫn quay clip demo: 5 kịch bản, gõ lệnh trực tiếp

Clip dài khoảng 15 phút. Bạn gõ từng lệnh và giải thích hệ thống đang làm gì, không chạy `make gd8-scene`.

Mỗi kịch bản (KB) có bốn phần:
- **Ý chính:** một câu người xem phải nhớ.
- **Giảng trước:** cơ chế, nói trước khi gõ.
- **Gõ và nói:** lệnh, kết quả đúng, câu nói kèm theo.
- **Chốt:** câu kết để chuyển cảnh.

Lời nói trong ngoặc kép là gợi ý, bạn nên nói lại theo cách của mình.

> **Mức độ kiểm chứng.** Ngày 30/12/2026 mọi lệnh trong mở đầu và KB1–KB5 đã chạy trên cụm thật. Kết quả thật kèm giải thích từng kịch bản: [ket-qua-clip.md](ket-qua-clip.md).

---

## 1. Mạch của clip

Câu hỏi xuyên suốt: *"Một bản sao dịch vụ chỉ sống vài giây chứng minh nó là ai bằng cách nào, và danh tính đó dùng để làm gì?"*

| Phần | Câu hỏi được trả lời | Kỹ thuật mật mã | Lên hình |
|---|---|---|---|
| Mở đầu | Danh tính từ đâu ra? | Chuỗi X.509, SPIFFE/SPIRE | 1:45 |
| **KB1** Pod lạ gọi thanh toán (AT-01) | Vì sao không tin IP và API key? | mTLS, TLS 1.3 | 2:00 |
| **KB2** Phát lại, sửa request, trộm token (AT-06, AT-07) | Proxy cắt TLS thì sao? | Chữ ký ECDSA P-256 (RFC 9421), SHA-256, nonce | 2:45 |
| **KB3** Làm thay người dùng (AT-10, AT-11) | Dịch vụ nhân danh Alice thế nào mà không lạm quyền? | Đổi token RFC 8693, JWS ES256, `cnf` | 2:45 |
| **KB4** Khóa và secret theo danh tính (AT-12, AT-14) | Ai được dùng khóa giải mã? | AES-256-GCM, bọc khóa, HKDF | 2:15 |
| **KB5** Thu hồi danh tính (AT-13) | Danh tính lộ thì dừng lại bằng cách nào? | Chứng chỉ ngắn hạn, xoay khóa | 2:45 sau khi cắt |
| Kết | Kết quả và giới hạn | — | 0:45 |

Quay đúng thứ tự này:
- KB4 đọc lại chính thanh toán vừa tạo ở KB3.
- KB5 thu hồi danh tính của payment-svc nên phải quay cuối.

---

## 2. Chuẩn bị (không quay)

### 2.1 Bật lab
Trên **LAPTOP** (Git Bash, thư mục `code/`):
```bash
make lab-up                 # nếu SSH lỗi vì IP nhà đổi: make lab-ip rồi chạy lại
make unseal
# chờ 1–2 phút cho SPIRE Server chạy lại
make gd8-preflight          # phải đủ 17 dòng ✔
scp -F infra/ssh_config scripts/gd8/clip.sh cp-01:~/demo/clip.sh
```

### 2.2 Mở hai terminal
Ở cả hai tab **A** và **B**:
```bash
ssh -F infra/ssh_config cp-01
source ~/demo/clip.sh       # tự nạp ~/demo/env.sh, in OR=… RE=… GW=… PA=…
PS1='$ '; clear
```
Nếu báo thiếu `~/demo/env.sh`, tạo lại theo [huong-dan-demo.md §1.2](huong-dan-demo.md).

Riêng tab **B**, chạy thêm lệnh sau và để nguyên suốt buổi quay:
```bash
keepalive                   # giữ payment-svc không về 0 pod trong lúc bạn giảng
```
payment-svc chạy trên Knative và tự tắt sau khoảng 5 phút không có lưu lượng. Thiếu bước này, lệnh giữa chừng sẽ chậm hoặc lỗi.

### 2.3 Mở sẵn trong VS Code
Chỉ lướt qua 5–10 giây mỗi file, để người xem thấy lời giảng khớp với mã.

| Phần | File | Chỉ vào |
|---|---|---|
| Mở đầu | [cluster-spiffe-ids.yaml](../../platform/identities/cluster-spiffe-ids.yaml) | khối `payment-svc`: `k8s:ns`, `k8s:sa`, `k8s:container-image` |
| KB1 | [p0/app.py:86](../../services/p0/app.py#L86), [tls.py:88](../../services/trustkit/trustkit/tls.py#L88) | P0 kiểm IP + key; bản mới kiểm chain rồi SPIFFE ID |
| KB2 | [httpsig.py:17](../../services/trustkit/trustkit/httpsig.py#L17) | 5 bước kiểm của bên nhận |
| KB3 | [sts.py:10](../../services/trustkit/trustkit/sts.py#L10) | thứ tự kiểm khi đổi token |
| KB4 | [envelope.py:3](../../services/trustkit/trustkit/envelope.py#L3), [report-svc.hcl](../../vault/policies/report-svc.hcl) | công thức seal; policy không có dòng nào về `payments-kek` |

### 2.4 Quy tắc khi quay
- **Không in lên màn hình:** `echo $TK`, `echo $DT`, `echo $P0KEY`, `echo $R`, `kubectl get secret -o yaml`. Các biến này chứa token hoặc key thật. Các lệnh trong tài liệu chỉ in phần an toàn.
- **Phông ≥ 16 pt**, cửa sổ rộng khoảng 140 cột, tắt thông báo Windows.
- **Gõ tay lệnh ngắn, dán lệnh dài** (có ghi "dán"). Trước lệnh quan trọng, gõ một dòng chú thích như `# phát lại y nguyên request` để làm phụ đề.
- **Khi dùng một hàm lần đầu**, gõ `type send` (hoặc tên hàm khác) và nói một câu về nó. Người xem sẽ thấy đó là `curl`, `openssl`, `kubectl` bình thường.
- **Mỗi KB quay thành một file riêng.** Hỏng cảnh nào quay lại cảnh đó. Đầu mỗi lần quay chạy `pods; clear`.

### 2.5 Bốn giới hạn thời gian
Vừa gõ vừa giảng nên rất dễ quá hạn:

| Thứ | Dùng được trong | Cách tránh |
|---|---|---|
| Request đã ký (KB2) | 60 s, cộng 30 s dung sai | Luôn ký mới bằng `sign1` ngay trước khi gửi |
| Token ủy quyền `$DT` (KB3) | 120 s | Đổi lại ngay trước bước report-svc |
| Token của Alice `$TK` (KB3) | 300 s | Lấy lại trước bước tạo đơn |
| TTL diễn tập (KB5) | 120 s | Thu hồi ngay sau khi thấy SVID xoay |

---

## 3. Mở đầu — Danh tính từ đâu ra (1:45)

**Ý chính:** danh tính được cấp dựa trên việc nền tảng *xác minh* pod là ai, không dựa trên IP hay mật khẩu.

### Giảng trước (slide hoặc sơ đồ, 45 s)
> "Đồ án xây một hệ thống đặt hàng gồm năm dịch vụ trên Kubernetes. Gateway nhận request của người dùng, order-svc tạo đơn, payment-svc thanh toán, sts đổi token, còn report-svc không có quyền thanh toán, dùng làm đối chứng.
>
> Các bản sao sinh ra rồi biến mất liên tục, IP đổi theo. Vì vậy hệ thống không hỏi *anh ở đâu*, mà hỏi *anh chứng minh được mình là ai không*."

Chuỗi tin cậy, chỉ từng tầng:
1. **Root CA** (ECDSA P-384): khóa riêng nằm ngoại tuyến trên laptop, không có trên cụm.
2. **Vault** giữ CA trung gian, chỉ được ký cho trust domain `nt2205.lab`.
3. **SPIRE** có CA riêng, sống 24 giờ.
4. **SVID**: chứng chỉ của từng pod, sống 1 giờ. Đây là "thẻ căn cước".

### Gõ và nói (1 phút)

**Bước 1. Điều kiện để được cấp danh tính**
```bash
kubectl get clusterspiffeid payment-svc -o jsonpath='{.spec}' | jq '{spiffeIDTemplate, workloadSelectorTemplates}'
```
> "Muốn là payment-svc, pod phải đúng namespace, đúng service account và đúng mã băm của image. SPIRE Agent hỏi kubelet để kiểm, pod không tự khai được. Trong này không có địa chỉ IP nào."

**Bước 2. Xem một SVID thật**
```bash
getchain
openssl x509 -in svid.pem -noout -issuer -dates -ext subjectAltName
```
Kết quả đúng: `URI:spiffe://nt2205.lab/ns/shop/sa/order-svc`, thời hạn khoảng 1 giờ.
> "Đây là chứng chỉ X.509 bình thường, khác ở chỗ tên không phải tên miền mà là SPIFFE ID, tức tên của dịch vụ. Khóa riêng đi kèm không ghi ra đĩa."

**Bước 3. Kiểm chuỗi về Root**
```bash
openssl verify -x509_strict -CAfile $CA -untrusted vault-int.pem -untrusted spire-ca.pem svid.pem
```
Kết quả đúng: `svid.pem: OK`.

**Chốt:** "Bây giờ thử tấn công, xem danh tính này có tác dụng gì."

---

## 4. KB1 — Pod lạ trong mạng gọi thẳng payment-svc (2:00)

**Ý chính:** cùng một kẻ tấn công, hệ thống cũ cho qua, hệ thống mới chặn ngay ở bắt tay TLS.

### Giảng trước (25 s, chiếu [p0/app.py:86](../../services/p0/app.py#L86))
> "Để so sánh, tôi dựng một bản cũ gọi là P0. Nó kiểm hai thứ: IP có thuộc mạng nội bộ không, và có đúng API key không. Key này dùng chung cho cả ba dịch vụ. Giả sử kẻ tấn công đã có một pod trong cụm và đọc được biến môi trường của một dịch vụ bất kỳ."

### Phần A. Hệ thống cũ

**Bước 1. Lấy key từ report-svc**, dịch vụ không liên quan đến thanh toán. Dán:
```bash
kubectl -n p0 exec deploy/report-svc -- printenv | cut -d= -f1 | grep -E 'API_KEY|DATABASE_URL'
P0KEY=$(kubectl -n p0 exec deploy/report-svc -- printenv API_KEY)
```
> "Tôi chỉ in tên biến, không in giá trị. Chỉ cần đọc được một pod là có key của cả hệ thống."

**Bước 2. Tạo một đơn hàng để làm mồi.** Dán:
```bash
OID=$(kubectl -n rogue exec attacker -- wget -qO- --header 'content-type: application/json' \
  --post-data '{"customer":"alice","item":"book","amount":10,"card_number":"4111111111111111"}' \
  http://order-svc.p0.svc:8080/orders | jq -r .order_id); echo $OID
```

**Bước 3. Pod lạ tự tạo thanh toán.** Dán:
```bash
kubectl -n rogue exec attacker -- wget -S -O- --header "x-api-key: $P0KEY" --header 'content-type: application/json' \
  --post-data "{\"order_id\":\"$OID\",\"amount\":5,\"card_number\":\"4000000000000002\"}" \
  http://payment-svc.p0.svc:8080/payments 2>&1 | grep -E 'HTTP/|payment_id'
kubectl -n p0 logs deploy/payment-svc --tail=1
```
Kết quả đúng: `201 Created`; log chỉ có `caller_ip`.
> "Tấn công thành công. Nhìn log cũng chỉ thấy một địa chỉ IP, không biết ai đã gọi."

### Phần B. Hệ thống mới

**Bước 4. Đối chứng: dịch vụ thật gọi được**
```bash
tk shop $OR call $HZ --expect $PAYMENT | jq '{local_spiffe_id, server_spiffe_id, tls_version, cipher, status}'
```
Kết quả đúng: `status 200`, `TLSv1.3`, đủ hai SPIFFE ID.
> "Đây là mTLS: *cả hai bên* cùng trình chứng chỉ và cùng kiểm nhau. `--expect` nghĩa là order-svc cũng đòi đúng danh tính payment-svc, không phải ai có chứng chỉ hợp lệ cũng được."

**Bước 5. Pod lạ, không có chứng chỉ**
```bash
nocert
authn
```
Kết quả đúng: phía client báo `unexpected eof` hoặc `errno=104`; phía server ghi `"reason":"no_client_certificate"`.
> "Phía tấn công chỉ thấy kết nối bị cắt. Lý do thật nằm ở log server. Không byte HTTP nào tới được ứng dụng."

**Bước 6. Pod lạ tự làm chứng chỉ mang tên order-svc**
```bash
fake $ORDER
mtls_fake; authn
```
Kết quả đúng: `fake` in đúng SPIFFE ID của order-svc, issuer là `attacker`; server ghi `chain_untrusted`.
> "Ai cũng viết được *tên* order-svc vào chứng chỉ. Nhưng không ai giả được *chữ ký* của CA, nên chuỗi không dẫn về Root và bị loại."

**Chốt:** "Đứng trong mạng không còn ý nghĩa gì. Phải có danh tính do SPIRE cấp."

---

## 5. KB2 — Tấn công từ vị trí proxy (2:45)

**Ý chính:** khi TLS bị cắt ở giữa đường, chữ ký trên từng request vẫn giữ được danh tính và tính toàn vẹn.

### Giảng trước (40 s, chiếu [httpsig.py:17](../../services/trustkit/trustkit/httpsig.py#L17))
> "mTLS chỉ bảo vệ từng chặng. Trên đường serverless, request đi qua gateway và Kourier, TLS kết thúc ở proxy. Nếu proxy bị chiếm, nó đọc và sửa được request. Vì vậy order-svc ký *chính request* bằng khóa riêng của SVID."

Bên nhận kiểm theo thứ tự, sai ở đâu dừng ở đó:

| # | Kiểm | Chống |
|---|---|---|
| 1 | Chứng chỉ của bên ký dẫn về Root, SPIFFE ID đã đăng ký | mạo danh |
| 2 | Chữ ký khớp khóa công khai trong chứng chỉ | sửa header, thiếu khóa riêng |
| 3 | Còn trong 60 giây, nonce chưa từng thấy | phát lại |
| 4 | SHA-256 của body khớp `Content-Digest` | sửa body |
| 5 | JWT-SVID hợp lệ, cùng SPIFFE ID với chứng chỉ | ghép token của người khác |

### Gõ và nói

**Bước 1. Xem một request đã ký.** Dừng ở đây giảng bao lâu cũng được, vì các bước sau sẽ ký mới.
```bash
R=$(sign1)
jq '{signer, method, path, body}' <<<"$R"
jq -r '.headers["signature-input"]' <<<"$R"
```
Chỉ vào dòng cuối:
- Trong ngoặc là danh sách thành phần được ký: method, địa chỉ đích, digest của body, JWT, chứng chỉ, `x-user`.
- `created` và `expires` cách nhau 60 giây.
- `nonce` là 128 bit ngẫu nhiên.
- `keyid` là mã băm của chứng chỉ, `alg` là ECDSA P-256.

**Bước 2. Gửi bình thường, rồi phát lại y nguyên.** Gõ liền ba lệnh:
```bash
R=$(sign1)
send <<<"$R"
send <<<"$R"
```
Kết quả đúng: lần 1 `403 token_required`; lần 2 `401 nonce_replay`.
> "Lần đầu là 403 chứ không phải 401: chữ ký *đã được chấp nhận*, chỉ còn thiếu token ủy quyền, sẽ nói ở kịch bản sau. Lần hai giống hệt từng byte nhưng nonce đã dùng nên bị từ chối."

⚠ Phải giải thích số 403 này, nếu không người xem tưởng demo lỗi.

**Bước 3. Sửa số tiền từ 1.000 thành 999.000**
```bash
sign1 | jq -c '.body|=sub("1000";"999000")' | send
```
Kết quả đúng: `401 content_digest_mismatch`.
> "Body đổi thì mã băm không còn khớp."

**Bước 4. Kẻ tấn công khôn hơn, tính lại luôn mã băm**
```bash
sign1 | jq -c '.body|=sub("1000";"999000")' | redigest | send
```
Kết quả đúng: `401 signature_invalid`.
> "Ai cũng tính được SHA-256. Nhưng mã băm nằm trong phần được ký, sửa nó thì chữ ký hỏng. Đây là lý do cần chữ ký số chứ không chỉ hàm băm."

**Bước 5. Đổi người dùng alice thành mallory**
```bash
sign1 | jq -c '.headers["x-user"]="mallory"' | send
```
Kết quả đúng: `401 signature_invalid`.

**Bước 6. Trộm token, không có khóa riêng**
```bash
sign1 | jq -c '.headers|=del(.signature,.["signature-input"])' | send
sign1 | steal
```
Kết quả đúng: `401 signature_missing`, rồi `401 signature_invalid`.
> "Lệnh đầu: chỉ có JWT đánh cắp, bỏ chữ ký. Lệnh sau: pod lạ có đủ JWT *và* chứng chỉ của order-svc, rồi ký bằng khóa của chính nó. Vẫn hỏng, vì chứng chỉ là công khai còn khóa riêng thì không. Token bị trộm một mình là vô dụng."

**Chốt:** "Biết chắc *dịch vụ nào* gọi rồi. Nhưng dịch vụ đó đang làm *thay cho ai*?"

---

## 6. KB3 — Ủy quyền: order-svc làm thay Alice (2:45)

**Ý chính:** order-svc không chuyển tiếp token của Alice. Nó đổi lấy một token hẹp hơn, ghi rõ ai làm thay ai và gắn với chứng chỉ của nó.

### Giảng trước (35 s, chiếu sơ đồ)
```
alice ──token Keycloak──▶ gateway ──▶ order-svc ──token ủy quyền──▶ payment-svc
                                        │  ▲
                 token alice + JWT-SVID ▼  │ token hẹp, ký ES256
                                         sts ──▶ Vault (giữ khóa ký)
```
> "Cách dễ nhất là order-svc chuyển thẳng token của Alice đi. Nhưng khi đó dịch vụ nào nhận được token cũng dùng được toàn bộ quyền của Alice. Chuẩn RFC 8693 giải quyết bằng cách *đổi token*: order-svc nộp token của Alice và JWT-SVID của chính nó cho sts."

### Gõ và nói

**Bước 1. Alice đăng nhập**
```bash
TK=$(token alice "openid orders:create payments:create")
echo "$TK" | jwt | jq '{preferred_username, aud, scope, tenant, iat, exp}'
```
> "Token này cấp cho order-svc: nhìn trường `aud`. Nó có hai quyền: tạo đơn và tạo thanh toán."

**Bước 2. order-svc đổi token**
```bash
DT=$(xchg $PAYMENT payments:create | jq -r ._token)
echo "$DT" | hdr
echo "$DT" | jwt | jq '{iss, preferred_username, act, aud, scope, cnf, iat, exp}'
```

| Trường | Giá trị | Ý nghĩa |
|---|---|---|
| `typ` (header) | `nt2205-delegation+jwt` | loại token riêng, không lẫn với token người dùng |
| `preferred_username` | `alice` | làm **thay ai** (định danh chính nằm ở `sub`) |
| `act.sub` | `…/sa/order-svc` | **ai** đang làm |
| `aud` | `…/sa/payment-svc` | chỉ payment-svc nhận |
| `scope` | `payments:create` | hẹp hơn token gốc |
| `exp − iat` | 120 s | sống 2 phút |
| `cnf.x5t#S256` | mã băm chứng chỉ | chỉ chủ chứng chỉ này dùng được |

> "sts ký token này bằng khóa trong Vault. Khóa không bao giờ rời Vault, sts chỉ gửi dữ liệu vào để ký."

**Bước 3. Đối chiếu `cnf` với chứng chỉ của order-svc**
```bash
tk shop $OR whoami | jq '{spiffe_id, x5t_s256}'
```
Kết quả đúng: `x5t_s256` trùng với `cnf.x5t#S256` ở trên.
> "Hai chuỗi giống nhau. Token bị khóa vào đúng chứng chỉ này."

**Bước 4. Tấn công: chuyển thẳng token của Alice**
```bash
pay $OR "$TK"
```
Kết quả đúng: `401 delegation_typ_invalid`.

**Bước 5. Tấn công: xin thêm quyền, rồi xin token cho dịch vụ khác**
```bash
xchg $PAYMENT "payments:create payments:read" | jq -c '{status, body}'
xchg $REPORT payments:create | jq -c '{status, body}'
```
Kết quả đúng: `400 scope_exceeds_subject`, rồi `400 exchange_target_not_allowed`.
> "Token gốc của Alice không có quyền đọc thanh toán, nên order-svc cũng không xin thêm được. Quyền chỉ có thể hẹp đi, không bao giờ rộng ra."

**Bước 6. Tấn công: report-svc nhặt được token của order-svc.** Gõ liền hai lệnh vì token chỉ sống 2 phút:
```bash
DT=$(xchg $PAYMENT payments:create | jq -r ._token)
pay $RE "$DT"
```
Kết quả đúng: `401 delegation_actor_mismatch`.
> "Token hợp lệ, chữ ký đúng, còn hạn. Nhưng người cầm nó không phải người được ghi trong token."

**Bước 7. Luồng hợp lệ từ đầu đến cuối**
```bash
TK=$(token alice "openid orders:create payments:create")
order
```
Kết quả đúng: `HTTP 201`, `payment_status: 201`, `storage.kek_version` có giá trị.
> "Alice qua gateway, order-svc đổi token, payment-svc kiểm token rồi hỏi OPA, bộ máy chính sách, trước khi ghi. Lần này mọi thứ đúng nên thành công."

**Chốt:** "Để ý mục `storage`: thanh toán này được lưu ở dạng mã hóa. Ta xem ai giải mã được."

---

## 7. KB4 — Khóa và secret theo danh tính (2:15)

**Ý chính:** không dịch vụ nào giữ mật khẩu hay khóa cố định. Quyền dùng khóa đi theo SPIFFE ID.

### Giảng trước (35 s, chiếu [envelope.py:3](../../services/trustkit/trustkit/envelope.py#L3))
> "Mỗi thanh toán có một khóa dữ liệu riêng, gọi là DEK, mã hóa bằng AES-256-GCM. DEK lại được *bọc* bằng khóa chính KEK nằm trong Vault. Cơ sở dữ liệu chỉ lưu bản mã và DEK đã bọc. Muốn đọc phải nhờ Vault mở bọc, và Vault hỏi: anh là ai?"

Hai chi tiết đáng nói:
- Mã khách hàng (tenant) và mã thanh toán được đưa vào cả AES-GCM lẫn bước bọc khóa. Tráo bản mã giữa hai bản ghi sẽ giải mã thất bại.
- Dịch vụ đăng nhập Vault bằng JWT-SVID, không bằng mật khẩu.

### Gõ và nói

**Bước 1. Xem dữ liệu lưu thật.** Dán:
```bash
Q "SELECT order_id, tenant, kek_version, encode(substr(ct,1,12),'hex') AS ct, left(wdek,24)||'…' AS wdek FROM shop.payments ORDER BY created_at DESC LIMIT 3"
```
Kết quả đúng: dòng đầu là `order_id` vừa tạo ở KB3; `wdek` bắt đầu bằng `vault:vN:`.
> "Tôi đang xem bằng quyền quản trị cơ sở dữ liệu mà vẫn không thấy số tiền hay tên người dùng, chỉ thấy bản mã. `vN` là phiên bản của khóa chính."

**Bước 2. Đối chứng: payment-svc mở được**
```bash
pick
unwrap shop $(PA) payment-svc
```
Kết quả đúng: `login 200`, `decrypt.status 200`, `plaintext_bytes 32`.
> "32 byte là đúng độ dài khóa AES-256. Công cụ chỉ in độ dài, không in khóa."

**Bước 3. Cùng yêu cầu đó, người gọi là report-svc**
```bash
unwrap shop $RE report-svc
```
Kết quả đúng: `login 200`, `decrypt.status 403`, `permission denied`.
> "Đăng nhập *thành công*, vì report-svc có danh tính thật. Nhưng danh tính đó không có quyền với khóa này. Xác thực và phân quyền là hai việc khác nhau."

**Bước 4. report-svc xin vai trò của payment-svc, rồi pod lạ tự ký JWT**
```bash
unwrap shop $RE payment-svc
unwrap rogue gd3-attacker payment-svc $PAYMENT
```
Kết quả đúng: `invalid subject (sub) claim`, rồi `failed to verify id token signature`.
> "Mỗi vai trò trong Vault gắn với đúng một SPIFFE ID. Và Vault kiểm chữ ký JWT bằng khóa công khai của SPIRE, nên JWT tự ký không qua được."

**Bước 5. Mật khẩu cơ sở dữ liệu cũng cấp tạm.** Dán:
```bash
dbas $RE report-svc "SELECT payment_id, wdek FROM shop.payments LIMIT 1" "SELECT * FROM shop.payments_daily LIMIT 3"
```
Kết quả đúng: user dạng `v-report-svc-…`, `lease_s 900`; câu đầu `42501` (không có quyền), câu sau `ok`.
> "Vault vừa tạo một tài khoản sống 15 phút. report-svc chỉ đọc được số liệu tổng hợp."

**Bước 6. So secret giữa hai hệ thống**
```bash
secrets_of -n p0
secrets_of -A -l 'app.kubernetes.io/name in (order-svc,report-svc,gateway,sts)'
secrets_of -n shop -l serving.knative.dev/service=payment-svc
```
Kết quả đúng: cả ba pod P0 dùng `p0-env`; bên mới rỗng, trừ `gateway-edge-tls`.
> "Ngoại lệ duy nhất là chứng chỉ TLS của gateway cho người dùng bên ngoài. Không còn secret nào để gọi giữa các dịch vụ."

**Chốt:** "Mọi quyền đều dựa vào danh tính. Vậy nếu danh tính bị lộ thì sao?"

---

## 8. KB5 — Xoay và thu hồi danh tính khi đang chạy (2:45 sau khi cắt)

**Ý chính:** không cần danh sách thu hồi. Ngừng cấp lại thì danh tính tự chết trong thời hạn TTL.

Quay thật mất khoảng 5–6 phút. Chia màn hình đôi: **A** bên trái để gõ, **B** bên phải để theo dõi.

### Giảng trước (25 s)
> "Chứng chỉ web thường sống nhiều tháng nên cần cơ chế thu hồi riêng. SPIFFE làm khác: chứng chỉ sống rất ngắn và được cấp lại liên tục. Muốn thu hồi, chỉ cần ngừng cấp. Bình thường TTL là 1 giờ; để demo tôi rút xuống 2 phút."

### Gõ và nói

**Bước 1. Tab B: gọi mTLS liên tục** (`keepalive` đã chạy từ §2.2)
```bash
watch_mtls
```
Kết quả đúng: `status 200` đều đặn, kèm `server_serial`.
> "Bên phải, order-svc gọi payment-svc liên tục, mỗi lần là một bắt tay mTLS mới."

**Bước 2. Tab A: rút TTL xuống 2 phút.** Dán:
```bash
svid
kubectl patch clusterspiffeid payment-svc --type=merge -p '{"spec":{"ttl":"2m"}}'
while sleep 2; do printf '%s ' $(date +%T); svid; done
```
Kết quả đúng: sau 5–8 giây `ttl_s` từ khoảng 3610 còn 130, `serial` đổi. Con số 130 gồm 10 giây SPIRE lùi giờ bắt đầu để bù lệch đồng hồ.

**Bước 3. Chờ xoay vòng, khoảng 50–70 giây.** Để vòng lặp chạy và giảng:
> "SPIRE cấp chứng chỉ mới khi cái cũ đi được nửa đời, nên luôn có khoảng gối đầu. payment-svc nhận chứng chỉ mới qua một kết nối luôn mở tới Agent, và dùng nó cho kết nối kế tiếp, không cần khởi động lại."

Khi `serial` đổi, chỉ sang B: serial đổi theo và **không có dòng lỗi nào**. Bấm Ctrl+C ở A.

**Bước 4. Thu hồi**, làm ngay sau bước 3:
```bash
svid
date +%T; kubectl delete clusterspiffeid payment-svc
entry $PAYMENT
```
Kết quả đúng: `Found 0 entries`. Đọc to `not_after`, đó là hạn chót.
> "Đăng ký đã bị xóa. Nhưng nhìn bên phải: vẫn 200. Đây là điểm phải nói thẳng: thu hồi *không* có hiệu lực tức thì. Chứng chỉ đã phát vẫn dùng được đến khi hết hạn."

**Bước 5. Chờ tối đa 120 giây.** Đoạn này cắt hoặc tua nhanh (§10). Có thể giảng đánh đổi:
> "TTL càng ngắn thì cửa sổ rủi ro càng nhỏ, nhưng SPIRE phải cấp thường xuyên hơn, và nếu SPIRE ngừng thì hệ thống chịu được ít thời gian hơn."

**Bước 6. Khoảnh khắc bị từ chối.** Tab B chuyển từ `200` sang `certificate has expired`, đúng lúc `not_after`.
> "Đúng giờ đã báo trước. Trong lần chạy thử 30/12, từ lúc thu hồi đến lúc bị từ chối là 118 giây, không vượt TTL 120 giây."

**Bước 7. Khôi phục (BẮT BUỘC)**
```bash
kubectl apply -f ~/gd6/cluster-spiffe-ids.yaml
kubectl get clusterspiffeid payment-svc -o jsonpath='{.spec.ttl}'; echo
```
Kết quả đúng: B trở lại `200` sau khoảng 4–11 giây với serial mới; lệnh thứ hai in dòng rỗng (TTL về mặc định).
> "Đăng ký lại là dùng được ngay, không phải phát lại mật khẩu cho ai."

**Chốt:** "Danh tính được cấp tự động, xoay tự động, và chết tự động."

---

## 9. Kết (0:45, slide)

Số liệu từ [báo cáo GĐ7](../GD7/report.md):
- Hệ thống cũ: **12/15** ca tấn công thành công. Hệ thống mới: chặn **98/98**.
- Độ trễ trung vị: **1,25 ms → 17,76 ms** ở cấu hình đầy đủ. Phần lớn là chi phí đổi token.

Nói thẳng ba giới hạn, đây là điểm cộng:
- Cửa sổ thu hồi bằng TTL, tối đa 1 giờ ở cấu hình vận hành.
- Bộ nhớ nonce nằm riêng ở từng bản sao. Với thanh toán, cơ sở dữ liệu chặn thêm vì mỗi token ủy quyền chỉ dùng được một lần.
- Chiếm được cả máy chủ (node) thì dùng được các SVID đang có trên máy đó.

---

## 10. Dựng clip

- **Được cắt:** thời gian chờ ở KB5, lúc gõ sai, lúc lệnh chạy lâu.
- **Phải ghi rõ:** đoạn tua nhanh ở KB5 gắn chữ "tua nhanh ×8" và giữ cột giờ ở tab B trong khung hình. Cắt mà không ghi sẽ khiến số 118 giây mất giá trị.
- **Phụ đề nên có:** tên KB, mã AT, và mã lý do (`nonce_replay`, `chain_untrusted`…) phóng to khi xuất hiện.
- **Xem lại toàn bộ trước khi nộp:** không có token (chuỗi dài bắt đầu bằng `eyJ`), không có mật khẩu Grafana hay địa chỉ IP công khai của lab.

## 11. Sau khi quay

Tab A:
```bash
kubectl get clusterspiffeid payment-svc -o jsonpath='{.spec.ttl}'; echo      # rỗng
rm -f ~/demo/fake.key ~/demo/fake.crt; exit
```
Tab B: Ctrl+C, `kill %1`, `exit`. LAPTOP:
```bash
make gd8-clean
make lab-down               # tắt 3 EC2 để không tốn tiền
```

## 12. Khi kết quả khác mong đợi

| Hiện tượng | Xử lý |
|---|---|
| `signature_expired` (KB2) | Request ký quá lâu. Gõ lại `R=$(sign1)` rồi gửi ngay |
| `delegation_expired` (KB3 bước 6) | Token ủy quyền quá 2 phút. Chạy lại cả hai lệnh của bước 6 |
| `subject_token_expired` hoặc `user_token_expired` (KB3) | Lấy lại `TK=$(token alice "openid orders:create payments:create")` |
| `delegation_cnf_mismatch`, hoặc hai mã băm ở KB3 bước 3 khác nhau | SVID của order-svc vừa xoay. Chạy lại từ bước 2 |
| `502` hoặc `ReadTimeout` khi gõ `order` | payment-svc đang khởi động. Chạy `wake`, kiểm tab B còn `keepalive` |
| Hàm không in gì | Pod đã đổi. Chạy `pods` rồi thử lại |
| `authn` in kết quả cũ hoặc rỗng | Nó chỉ xem log 20 giây gần nhất. Chạy lại lệnh tấn công rồi `authn` ngay |
| KB4 bước 2 không phải `200` | Chạy lại `pick`. Nếu vẫn lỗi, bỏ bước này khỏi clip |
| Mở lại terminal | `ssh …`, `source ~/demo/clip.sh` |

Các sự cố khác: [huong-dan-demo.md §5](huong-dan-demo.md).
