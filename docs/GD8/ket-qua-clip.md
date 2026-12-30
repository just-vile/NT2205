# Kết quả chạy 5 kịch bản của clip demo và giải thích

Chạy ngày 30/12/2026 trên cụm thật (3 EC2, k3s), dùng đúng các lệnh trong [huong-dan-quay-clip.md](huong-dan-quay-clip.md). Tài liệu này ghi kết quả thật của từng bước và giải thích *vì sao* ra kết quả đó.

Bản ghi đầy đủ: [evidence/clip-20261230T024906Z/](evidence/clip-20261230T024906Z/). Output dưới đây được rút gọn, giữ nguyên giá trị; `…` là phần lược bớt.

## Tóm tắt

| Kịch bản | Số lần tấn công | Kết quả | Bản ghi |
|---|---|---|---|
| Mở đầu: chuỗi tin cậy | — | SVID kiểm được về Root | [mo-dau.txt](evidence/clip-20261230T024906Z/mo-dau.txt) |
| KB1: pod lạ gọi payment-svc | 1 trên P0, 2 trên hệ thống mới | P0 **bị xâm nhập** (201); hệ thống mới chặn 2/2 | [kb1.txt](evidence/clip-20261230T024906Z/kb1.txt) |
| KB2: phát lại, sửa, trộm token | 6 | chặn 6/6 | [kb2.txt](evidence/clip-20261230T024906Z/kb2.txt) |
| KB3: lạm dụng ủy quyền | 4 | chặn 4/4; luồng hợp lệ 201 | [kb3.txt](evidence/clip-20261230T024906Z/kb3.txt) |
| KB4: dùng khóa, đọc dữ liệu trái quyền | 4 | chặn 4/4; đối chứng 200 | [kb4.txt](evidence/clip-20261230T024906Z/kb4.txt) |
| KB5: xoay và thu hồi | — | xoay 0/31 lỗi; thu hồi có hiệu lực sau 118 s; khôi phục 5 s | [kb5.txt](evidence/clip-20261230T024906Z/kb5.txt) |

---

## Mở đầu — Danh tính từ đâu ra

| Lệnh | Kết quả thật |
|---|---|
| `kubectl get clusterspiffeid payment-svc …` | `k8s:ns:shop`, `k8s:sa:payment-svc`, `k8s:container-image:…@sha256:760015e2…` |
| `openssl x509 -in svid.pem …` | issuer `SPIRE Server CA nt2205.lab`; `URI:spiffe://nt2205.lab/ns/shop/sa/order-svc`; hiệu lực 02:48:05 → 03:48:15 |
| `openssl verify -x509_strict …` | `svid.pem: OK` |

**Giải thích**
- **Điều kiện cấp danh tính** gồm namespace, service account và mã băm image. SPIRE Agent hỏi kubelet để biết pod thật sự là gì, nên pod không tự khai được. Không có điều kiện nào về IP.
- **SVID sống 1 giờ.** Khoảng 10 giây dư ra là do SPIRE lùi giờ bắt đầu để bù lệch đồng hồ giữa các máy.
- **`OK`** nghĩa là chuỗi SVID → CA của SPIRE → CA trung gian trong Vault → Root đều có chữ ký hợp lệ. Người kiểm chỉ cần tin một thứ duy nhất là Root, và khóa riêng của Root không nằm trên cụm.

---

## KB1 — Pod lạ trong mạng gọi thẳng payment-svc (AT-01)

| # | Hành động | Kết quả thật |
|---|---|---|
| 1 | P0: pod lạ dùng API key đọc từ report-svc | **`201 Created`**, `payment_id 94e060d2-…` |
| 2 | P0: xem log | `"event":"allow"`, `"caller_ip":"10.42.1.136"` |
| 3 | Mới: order-svc thật gọi (đối chứng) | `200`, `TLSv1.3`, `TLS_AES_256_GCM_SHA384`, có SPIFFE ID của cả hai bên |
| 4 | Mới: pod lạ, không chứng chỉ | kết nối bị cắt; server ghi `deny / no_client_certificate` |
| 5 | Mới: pod lạ, chứng chỉ tự làm mang tên order-svc | `errno=104`; server ghi `deny / chain_untrusted` |

**Giải thích**
- **Vì sao P0 thua.** P0 hỏi hai câu: IP có thuộc mạng nội bộ không, và có đúng key không. Pod lạ nằm trong cụm nên qua câu đầu. Key dùng chung cho cả ba dịch vụ nên đọc được một pod là qua câu sau.
- **P0 còn không biết mình bị tấn công.** `10.42.1.136` chính là IP của pod kẻ tấn công, nhưng log ghi `allow`. IP không nói lên đó là dịch vụ nào.
- **Bước 4 thất bại ở tầng TLS.** Server bắt buộc client trình chứng chỉ. Request HTTP không bao giờ tới được ứng dụng, nên lỗi trong mã ứng dụng cũng không bị khai thác từ đây.
- **Bước 5 cho thấy tên không phải bằng chứng.** Chứng chỉ giả ghi đúng SPIFFE ID của order-svc, nhưng do `attacker` tự ký. Server kiểm chuỗi chữ ký *trước*, đọc tên *sau*, nên không cần xét tới tên.
- **Kẻ tấn công không biết lý do.** Phía client chỉ thấy kết nối bị cắt; lý do cụ thể chỉ có trong log server.

---

## KB2 — Tấn công từ vị trí proxy (AT-06, AT-07)

| # | Hành động | Kết quả thật | Bị chặn ở bước |
|---|---|---|---|
| 1 | Gửi request đã ký (đối chứng) | `403 token_required`, rule `P4` | qua hết 5 bước xác thực |
| 2 | Phát lại y nguyên | `401 nonce_replay` | 3. nonce |
| 3 | Sửa 1.000 → 999.000 | `401 content_digest_mismatch` | 4. mã băm body |
| 4 | Sửa số tiền và tính lại mã băm | `401 signature_invalid` | 2. chữ ký |
| 5 | Đổi `x-user` alice → mallory | `401 signature_invalid` | 2. chữ ký |
| 6 | Chỉ có JWT và chứng chỉ, bỏ chữ ký | `401 signature_missing` | thiếu header |
| 7 | JWT + chứng chỉ của nạn nhân, ký bằng khóa khác | `401 signature_invalid` | 2. chữ ký |

Phần được ký trong lần chạy này:
```
wsig=("@method" "@target-uri" "content-digest" "workload-identity" "workload-certificate" "content-type" "x-user");
created=1798598974; expires=1798599034; alg="ecdsa-p256-sha256"; nonce="lEq64eUzwFpX1958gPg-BQ"; keyid="g6HUoWok…"
```

**Giải thích**
- **403 ở dòng 1 là kết quả tốt.** 401 nghĩa là "tôi không biết anh là ai", 403 nghĩa là "tôi biết, nhưng anh chưa được phép". Chữ ký đã được chấp nhận; request chỉ thiếu token ủy quyền của KB3.
- **Dòng 2: chữ ký đúng vẫn bị từ chối.** Bản sao giống hệt từng byte nên chữ ký vẫn hợp lệ. Thứ chặn nó là nonce, một số ngẫu nhiên 128 bit chỉ được dùng một lần.
- **Dòng 3 và 4 cho thấy vì sao cần cả hàm băm lẫn chữ ký.** Hàm băm phát hiện body bị đổi, nhưng ai cũng tính lại được. Chữ ký phủ lên mã băm, mà muốn ký lại phải có khóa riêng. Hai lớp ghép lại mới kín.
- **Dòng 6 và 7: token bị trộm là vô dụng.** JWT và chứng chỉ đi kèm request nên proxy thấy được. Khóa riêng thì không bao giờ được gửi đi. Đây gọi là ràng buộc token với người gửi.
- **Giới hạn.** Bộ nhớ nonce nằm riêng trong từng bản sao của payment-svc (rủi ro R-06). Với thanh toán, cơ sở dữ liệu chặn thêm vì mỗi token ủy quyền chỉ dùng được một lần.

---

## KB3 — Ủy quyền: order-svc làm thay Alice (AT-10, AT-11)

Token trước và sau khi đổi:

| Trường | Token của Alice | Token ủy quyền do sts cấp |
|---|---|---|
| Loại (`typ`) | token Keycloak | `nt2205-delegation+jwt`, ES256 |
| Người dùng | alice | alice |
| Người thực hiện (`act.sub`) | không có | `…/sa/order-svc` |
| Nơi nhận (`aud`) | `…/sa/order-svc` | `…/sa/payment-svc` |
| Quyền (`scope`) | `openid orders:create payments:create` | `payments:create` |
| Thời hạn | 300 s | 120 s |
| Ràng buộc (`cnf.x5t#S256`) | không có | `g6HUoWok60i8…` |

| # | Hành động | Kết quả thật |
|---|---|---|
| 1 | Mã băm chứng chỉ của order-svc | `g6HUoWok60i8…`, **trùng** `cnf` |
| 2 | Chuyển thẳng token của Alice | `401 delegation_typ_invalid` |
| 3 | Xin thêm quyền `payments:read` | `400 scope_exceeds_subject` |
| 4 | Xin token cho report-svc | `400 exchange_target_not_allowed` |
| 5 | report-svc dùng token của order-svc | `401 delegation_actor_mismatch` |
| 6 | Luồng hợp lệ | `201`, đơn `o-82af2ce6e8c6`, `kek_version 10`, user DB `v-payment-svc-oxmhanlb-…` |

**Giải thích**
- **Token mới hẹp hơn ở mọi chiều:** ít quyền hơn, ít nơi nhận hơn, sống ngắn hơn. Nếu lộ, thiệt hại cũng nhỏ hơn.
- **`sub` và `act` tách riêng** nên log luôn trả lời được hai câu: làm *thay ai* và *ai* làm.
- **Dòng 1:** token chứa mã băm của đúng chứng chỉ order-svc đang dùng. Cùng giá trị này cũng là `keyid` trong chữ ký ở KB2, vì đó là một chứng chỉ.
- **Dòng 2:** token của Alice là thật và còn hạn, nhưng payment-svc chỉ nhận loại token do sts cấp. Nhờ vậy order-svc không thể mang quyền gốc của Alice đi nơi khác.
- **Dòng 3 và 4 do sts chặn, dòng 2 và 5 do payment-svc chặn.** Hai nơi kiểm độc lập, một nơi sai vẫn còn nơi kia.
- **Dòng 5:** chữ ký đúng, còn hạn, đúng nơi nhận. Chỉ sai người cầm: mTLS cho biết bên gọi là report-svc, còn token ghi order-svc.

---

## KB4 — Khóa và secret theo danh tính (AT-12, AT-14)

Dữ liệu lưu thật của đơn vừa tạo ở KB3:
```
 o-82af2ce6e8c6 | t-alpha | 10 | 364a010b4b85665cca8fb0fe | vault:v10:ziX7elJtvhD5/S…
```

| # | Hành động | Kết quả thật |
|---|---|---|
| 1 | payment-svc xin mở khóa DEK (đối chứng) | đăng nhập `200`, giải bọc `200`, 32 byte |
| 2 | report-svc xin mở **cùng** DEK đó | đăng nhập `200`, giải bọc **`403 permission denied`** |
| 3 | report-svc xin vai trò payment-svc | `400 invalid subject (sub) claim` |
| 4 | Pod lạ tự ký JWT mạo danh payment-svc | `400 failed to verify id token signature` |
| 5 | report-svc đọc bảng payments | `42501 permission denied for table payments` |
| 6 | report-svc đọc bảng tổng hợp (đối chứng) | được; user `v-report-svc-lyzk85jf-…`, sống 900 s, có TLS |

Secret Kubernetes mà pod dùng:

| Hệ thống | Kết quả thật |
|---|---|
| P0 | cả 3 pod dùng chung `p0-env` |
| Mới | 5 dịch vụ không dùng secret nào, trừ `gateway-edge-tls` ở gateway |

**Giải thích**
- **Mã hóa hai lớp.** Mỗi thanh toán có một khóa riêng (DEK, 32 byte = AES-256). DEK được bọc bằng khóa chính (KEK) nằm trong Vault. Người quản trị cơ sở dữ liệu đọc được bảng nhưng chỉ thấy bản mã. Số tiền, loại tiền và người dùng nằm trong bản mã đó.
- **Dòng 1 và 2 là cặp quan trọng nhất.** Yêu cầu giống hệt nhau, chỉ khác danh tính. report-svc *đăng nhập được* vì nó là dịch vụ thật, nhưng *không được phép* dùng khóa này. Xác thực và phân quyền là hai việc riêng.
- **Dòng 3:** mỗi vai trò trong Vault gắn với đúng một SPIFFE ID.
- **Dòng 4:** Vault kiểm chữ ký JWT bằng khóa công khai lấy từ SPIRE, nên ghi đúng tên mà ký bằng khóa khác thì vô ích. Đây là cùng một bài học với chứng chỉ giả ở KB1.
- **Dòng 5 và 6:** tài khoản cơ sở dữ liệu do Vault tạo lúc cần và tự hết hạn sau 15 phút. Không có mật khẩu cố định nào để lộ.
- **Ngoại lệ** `gateway-edge-tls` là chứng chỉ TLS cho người dùng bên ngoài, không phải chìa khóa để gọi dịch vụ khác. Secret của thành phần nền tảng như Keycloak vẫn còn tĩnh (rủi ro R-11).

---

## KB5 — Xoay và thu hồi danh tính khi đang chạy (AT-13)

TTL diễn tập là 2 phút (bình thường 1 giờ). Trong suốt thời gian này, order-svc gọi payment-svc liên tục, mỗi lần một bắt tay mTLS mới.

| Giờ (UTC) | Sự kiện | order-svc gọi payment-svc | Serial SVID |
|---|---|---|---|
| 02:51:18 | Rút TTL xuống 2 phút | 200 | `5f272038feab` |
| 02:51:22 | payment-svc nhận SVID ngắn hạn | 200 | `116b5be613b9` |
| 02:52:13 | SVID tự xoay | 200 | `2417b7466a22` |
| 02:52:15 | **Thu hồi:** xóa đăng ký, `Found 0 entries` | vẫn 200 | `2417b7466a22` |
| 02:54:13 | SVID hết hạn (`not_after` = 02:54:13) | **`certificate has expired`** | — |
| 02:54:17 | Đăng ký lại | lỗi thêm vài giây | — |
| 02:54:22 | Dùng lại được | 200 | `1d1f90320c34` |

| Số đo | Kết quả |
|---|---|
| Lỗi từ lúc đổi TTL đến lúc thu hồi (gồm một lần xoay) | **0 / 31** lần gọi |
| Thu hồi → bị từ chối | **118 giây** (≤ TTL 120 giây) |
| Đăng ký lại → dùng được | **5 giây** |

**Giải thích**
- **Xoay không gây gián đoạn** vì chứng chỉ mới tới khi chứng chỉ cũ mới đi được khoảng nửa đời. payment-svc dùng chứng chỉ mới cho kết nối kế tiếp mà không khởi động lại. Serial đổi hai lần nhưng không lần gọi nào lỗi.
- **Con số `ttl_s 130`** là 120 giây cộng 10 giây SPIRE lùi giờ bắt đầu.
- **Thu hồi không có hiệu lực tức thì.** Xóa đăng ký chỉ khiến SPIRE ngừng cấp mới. Chứng chỉ đã phát vẫn đúng chữ ký và còn hạn, nên order-svc vẫn chấp nhận thêm 118 giây.
- **Thời điểm chết biết trước.** Lỗi xuất hiện đúng giây ghi trong `not_after`. Không cần danh sách thu hồi, cũng không cần báo cho bên nào.
- **Cái giá.** Ở cấu hình thật TTL là 1 giờ nên cửa sổ này tối đa 1 giờ (rủi ro R-01). TTL ngắn hơn thì an toàn hơn, nhưng SPIRE phải cấp thường xuyên hơn và hệ thống chịu được ít thời gian hơn khi SPIRE ngừng.
- **Khôi phục nhanh** vì không có mật khẩu nào phải phát lại; pod tự nhận danh tính mới.

---

## Ba điều rút ra từ cả năm kịch bản

1. **Tên không phải bằng chứng, chữ ký mới là bằng chứng.** Chứng chỉ giả (KB1), chữ ký lại (KB2) và JWT tự ký (KB4) đều ghi đúng tên và đều bị loại vì cùng một lý do.
2. **Biết là ai chưa đủ để cho phép.** report-svc luôn xác thực thành công nhưng bị từ chối ở KB3 và KB4.
3. **Mọi thứ đều có hạn.** SVID 1 giờ, token ủy quyền 2 phút, chữ ký 60 giây, tài khoản cơ sở dữ liệu 15 phút. Thứ bị lộ sẽ tự mất giá trị.

## Chạy lại

```bash
# KB1–KB4 và mở đầu: lấy lệnh trực tiếp từ hướng dẫn ("## 3." mở đầu, "## 4." KB1 … "## 7." KB4)
python scripts/gd8/clip_run.py "## 5." | ssh -F infra/ssh_config cp-01 'bash -s'
# KB5: khoảng 4–5 phút, tự khôi phục khi xong
ssh -F infra/ssh_config cp-01 'bash -s' < scripts/gd8/clip_kb5.sh
```
