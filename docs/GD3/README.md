# GĐ3 — Xác thực service-to-service (28/12/2026 – 03/01/2027): báo cáo hoàn thành

Ngày thực hiện: 10/12/2026 (làm sớm so với lịch). Trạng thái: **hoàn thành**, còn một bước cần làm tay (push GHCR, §8). Track C, D.

## 1. Sản phẩm đầu ra

| Sản phẩm (theo kế hoạch) | Vị trí | Trạng thái |
|---|---|---|
| Thư viện `trustkit`: SSLContext từ Workload API, **chỉ TLS 1.3**, kiểm **exact SPIFFE ID** (URI SAN, không chỉ CA), **tự nạp lại khi SVID xoay vòng** | [services/trustkit/](../../services/trustkit/) | ✅ 79 pytest ([pytest](evidence/)) |
| Track C: mTLS order-svc ↔ payment-svc | [order-svc](../../services/order-svc/app.py), [payment-svc](../../services/payment-svc/app.py) (Knative) | ✅ C-01 |
| Track D: request ký RFC 9421 bằng khóa SVID + JWT-SVID aud = callee + `created`/`nonce` + Content-Digest, đi qua gateway kết thúc TLS | [httpsig.py](../../services/trustkit/trustkit/httpsig.py), [gateway](../../services/gateway/app.py) | ✅ D-01 |
| Test âm: sai ID, hết hạn, sai trust domain, CA tự ký (C) + phát lại, sửa body/header (D) | `make gd3-tests` ([scripts/gd3/](../../scripts/gd3/)) | ✅ **31/31** ca đạt, [evidence/D3_authentication.csv](../../evidence/D3_authentication.csv) |
| Build image bằng `make images`, manifest **ghim image theo digest**, đúng selector SPIRE của AT-02 | [services/Dockerfile](../../services/Dockerfile), [images.lock](../../services/images.lock), [k8s/gd3.yaml](../../services/k8s/gd3.yaml), [cluster-spiffe-ids.yaml](../../platform/identities/cluster-spiffe-ids.yaml) | ✅ ghim digest; ⚠️ chưa push GHCR (§8) |

Điều kiện hoàn thành trong kế hoạch: *toàn bộ test âm của C và D bị từ chối với lý do cụ thể trong log.* Đạt: 27 ca âm bị từ chối, mỗi ca có mã lý do trong log JSON của service đích (sự kiện `authn`, `decision=deny`), khớp mã mong đợi; 4 ca đối chứng dương được chấp nhận (§5).

## 2. Hai đường gọi

```text
                 Track C — đường trực tiếp (mTLS đầu-cuối)
gateway ══mTLS══▶ order-svc ══mTLS (SVID order ↔ SVID payment, exact ID hai phía)══▶ payment-svc :8443
  (caller)          :8443          Service payment-svc-mtls → pod Knative (không qua activator)

                 Track D — đường qua proxy kết thúc TLS
order-svc ══mTLS══▶ gateway :8443 ──HTTP──▶ Kourier ──▶ activator ──▶ queue-proxy ──▶ payment-svc :8080
          request ký RFC 9421 bằng khóa X.509-SVID của order-svc + JWT-SVID (aud = payment-svc) đi xuyên qua
```

| Service | Chạy dưới dạng | Listener | Bên gọi được phép (registry) |
|---|---|---|---|
| order-svc | Deployment, wk-01 | :8443 mTLS, :8080 health | gateway |
| payment-svc | Knative ksvc, scale-to-zero, wk-01 | :8443 mTLS (Service `payment-svc-mtls`), :8080 cổng Knative | order-svc (ở mTLS và ở chữ ký) |
| report-svc (đối chứng) | Deployment, wk-01 | :8443 mTLS, :8080 health | gateway |
| gateway | Deployment, ns `edge`, wk-01 | :8443 mTLS → route `/payments` → Kourier | order-svc |

- Danh tính mong đợi, `allowed_callers`, endpoint, URI logic và route đọc từ [registry.yaml](../../platform/identities/registry.yaml) (version 2), mount vào pod qua ConfigMap `nt2205-registry`.
- Service **không mở cổng trước khi có SVID**, và thoát (fail-closed) nếu SVID nhận được không phải ID của chính nó trong registry.
- Pod: không token Kubernetes, root FS chỉ đọc, `runAsNonRoot` (uid 10001), drop ALL capabilities, seccomp RuntimeDefault. Khóa SVID nạp vào OpenSSL qua `memfd` (vùng nhớ ẩn danh), không có file khóa.

## 3. trustkit — Track C (mTLS)

Cơ chế M5 ([07-crypto-design §3.1](../GD0/07-crypto-design.md)), hiện thực ở [tls.py](../../services/trustkit/trustkit/tls.py):

| Yêu cầu | Hiện thực |
|---|---|
| Chỉ TLS 1.3, không hạ cấp | `minimum_version = maximum_version = TLSv1_3`; client TLS 1.2 → `tls_version_rejected` (C-09). Thực tế: `TLSv1.3`, `TLS_AES_256_GCM_SHA384` |
| Trust store chỉ bundle `nt2205.lab` | `load_verify_locations(cadata=bundle)` từ Workload API (1 CA = Root offline), không `load_default_certs`; `VERIFY_X509_STRICT`; tắt `PARTIAL_CHAIN` (CA trung gian không thành trust anchor — pytest `test_intermediate_is_not_a_trust_anchor`) |
| Exact SPIFFE ID | Lớp con `ssl.SSLObject` (asyncio/uvicorn, httpx async) và `ssl.SSLSocket` (httpx sync) ghi đè `do_handshake`: sau handshake, trước byte ứng dụng đầu tiên, đòi đúng 1 URI SAN, profile leaf (`CA:FALSE`, `digitalSignature`), trust domain, rồi so **chuỗi chính xác** với tập cho phép. Không prefix, không wildcard (pytest: `…/order-svc-v2`, `…/order-svc/extra`, `…/Order-svc` đều bị từ chối) |
| Cả hai phía | Server: `allowed_callers` của service; client: ID của đầu kia kênh TLS theo route (C-03: order-svc gọi nhầm gateway khi chờ payment-svc → client cắt kết nối) |
| Tự nạp lại SVID | `ServerContexts`: mỗi SVID/bundle mới → SSLContext mới, gán nguyên tử; callback SNI (OpenSSL gọi với **mọi** ClientHello, kể cả không có SNI) chuyển kết nối mới sang context mới. `ClientContexts`/`Caller`: dựng lại theo `generation`, pool httpx cũ đóng sau 60 s. Đổi cả trust anchor (bundle mới) cũng không cần khởi động lại (pytest `test_server_reloads_svid_and_bundle_without_restart`, có và không có SNI) |
| Kết nối keep-alive sống qua `notAfter` của peer | `PeerExpiryMiddleware` trả 401 `peer_cert_expired` cho request đến sau `notAfter` của chứng chỉ đã xác thực kết nối (pytest `test_keepalive_after_peer_cert_expiry`) |
| Không vé phiên | `OP_NO_TICKET`: không resumption, mỗi kết nối kiểm lại chứng chỉ |
| Lý do trong log | Mọi từ chối ghi `{"event":"authn","layer":"tls","decision":"deny","reason":…}`; lỗi OpenSSL ánh xạ về mã ổn định (`cert_expired`, `chain_untrusted`, `no_client_certificate`, `name_constraints_violation`, `tls_version_rejected`, `not_tls`, `spiffe_id_not_allowed`, `trust_domain_mismatch`, `uri_san_count`, `leaf_profile`) |

`spiffe-tls` (py-spiffe, experimental) không được dùng: trustkit tự dựng SSLContext từ `X509Context` của `spiffe` 0.4.0 để logic kiểm tra lộ rõ (đúng phương án dự phòng trong kế hoạch).

## 4. trustkit — Track D (RFC 9421 + JWT-SVID)

Cơ chế M7/M8 ([07-crypto-design §3.3](../GD0/07-crypto-design.md)), hiện thực ở [httpsig.py](../../services/trustkit/trustkit/httpsig.py) trên thư viện `http-message-signatures` 3.1.0:

```text
Content-Digest:             sha-256=:<b64 SHA-256(body)>:
Workload-Identity:          <JWT-SVID ES256, aud = spiffe://nt2205.lab/ns/shop/sa/payment-svc, TTL 5 phút>
Workload-Certificate:       :<b64 DER X.509-SVID leaf của order-svc>:
Workload-Certificate-Chain: :<b64 DER CA SPIRE>:, :<b64 DER Intermediate Vault>:
Signature-Input: wsig=("@method" "@target-uri" "content-digest" "workload-identity" "workload-certificate"
                       "content-type" "x-user");created=…;keyid="<x5t#S256>";alg="ecdsa-p256-sha256";
                       expires=created+60;nonce="<128 bit>";tag="nt2205-s2s"
Signature:       wsig=:<r‖s, 64 byte>:
```

Bên nhận từ chối ở bước đầu tiên thất bại: (0) thiếu/lặp header an ninh → (1) `Workload-Certificate` dựng path về bundle bằng OpenSSL (pyOpenSSL: X509_STRICT, name constraints URI, pathlen, hạn) + exact ID thuộc `allowed_callers` → (2) `keyid` = x5t#S256 của chứng chỉ, chữ ký ECDSA hợp lệ với khóa công khai của nó và phủ đủ thành phần bắt buộc + mọi header nhạy cảm có mặt → (3) `created` ±30 s, `expires − created ≤ 60 s`, nonce chưa thấy (cache 90 s theo keyid, kiểm **sau** chữ ký) → (4) Content-Digest khớp body → (5) JWT-SVID: chỉ ES256, `kid` từ bundle JWT của Workload API, `aud` đơn = chính mình, `iss` = `https://oidc-discovery.nt2205.lab`, TTL ≤ 5 phút, **`sub` = SPIFFE ID của chứng chỉ đã ký request**.

- Bước 5 gắn bearer token với khóa: JWT-SVID đánh cắp không dùng được nếu không có khóa riêng của SVID cùng ID (D-08, D-09, D-10, D-11).
- `@target-uri` tính theo **URI logic** của bên nhận trong registry (`https://payment-svc.shop.svc/payments`), không theo Host thực tế, vì gateway/Kourier viết lại Host và scheme. Request ký cho service khác không verify được ở đây (pytest `test_request_signed_for_another_service`).
- **Gateway không kiểm chữ ký đi qua nó** (chữ ký dành cho payment-svc): chỉ xác thực transport của route và chuyển nguyên request (bỏ hop-by-hop, thêm `Via`/`Forwarded` không được ký). Lần chạy đầu gateway đã kiểm nhầm chữ ký như thể nó là bên nhận và trả 401; đã sửa (`verify_signature=False`) và thêm test hồi quy.
- Kiểm chứng định dạng độc lập với thư viện: pytest `test_wire_format_independent_check` dựng lại signature base theo RFC 9421 §2.5 và verify chữ ký `r‖s` bằng `cryptography`.

## 5. Kết quả kiểm thử

### 5.1 pytest (`make test`)

79 test, chạy trong image Linux `python:3.12-slim` (OpenSSL 3.5.9, đường nạp khóa memfd): [pytest-20261210T090048Z.txt](evidence/pytest-20261210T090048Z.txt). PKI giả lập ([tests/pki.py](../../services/trustkit/tests/pki.py)) có cùng hình dạng chuỗi thật (Root P-384 → Intermediate P-256 `pathlen:1` + name constraints URI → CA SPIRE `pathlen:0` → SVID), khóa sinh mới mỗi lần chạy. Gồm handshake thật trên 127.0.0.1 (`test_tls.py`), uvicorn + httpx đầu-cuối (`test_e2e.py`, gồm đường wake khi 0 pod), mọi bước từ chối của RFC 9421/JWT (`test_httpsig.py`), cú pháp SPIFFE ID (`test_spiffeid.py`).

### 5.2 Trong cụm (`make gd3-verify`, `make gd3-tests`)

Bảng đầy đủ (31 dòng, expected/actual + lý do trong log server): [evidence/D3_authentication.csv](../../evidence/D3_authentication.csv); bản đọc được [negative-20261210T090713Z.txt](evidence/negative-20261210T090713Z.txt), luồng dương [verify-20261210T090649Z.txt](evidence/verify-20261210T090649Z.txt).

| ID | AT | Kẻ tấn công / tình huống | Mong đợi | Lý do trong log server |
|---|---|---|---|---|
| C-01 | — | gateway → order-svc → payment-svc (direct) | 201 | payment-svc: `authn=mtls+httpsig`, caller order-svc |
| C-02 | AT-04 | report-svc (SVID hợp lệ của chính nó) → payment-svc:8443 | từ chối | `spiffe_id_not_allowed` |
| C-03 | — | order-svc chờ payment-svc, đầu kia là gateway | client từ chối | client: `spiffe_id_not_allowed` |
| C-04 | AT-01 | pod `rogue` không SVID | từ chối | `no_client_certificate` |
| C-05 | AT-03 | CA tự dựng ký `spiffe://nt2205.lab/ns/shop/sa/order-svc` | từ chối | `chain_untrusted` |
| C-06 | sai trust domain | CA của `evil.lab` ký `spiffe://evil.lab/…` | từ chối | `chain_untrusted` |
| C-07 | đối chứng | SVID order-svc thật do SPIRE ký (`x509 mint`, TTL 30 s), còn hạn | 201 | allow |
| C-08 | AT-05 | cùng SVID đó, sau `notAfter` | từ chối | `cert_expired` |
| C-09 | — | client TLS 1.2 | từ chối | `tls_version_rejected` |
| C-10 | — | HTTP thường vào cổng mTLS | từ chối | `not_tls` |
| C-11 | AT-04 | report-svc → order-svc:8443 | từ chối | order-svc: `spiffe_id_not_allowed` |
| C-12 | AT-02 | pod đúng ns + SA + nhãn payment-svc, image khác digest | không SVID | Workload API: no identity issued |
| C-13 | đối chứng | như trên, đúng image payment-svc | có SVID | — |
| D-01 | — | gateway → order-svc → gateway → Kourier → payment-svc | 201 | `authn=httpsig`, caller order-svc |
| D-02 | đối chứng | gateway chuyển nguyên request đã ký | 201 | allow |
| D-03 | AT-06 | gateway phát lại D-02 | 401 | `nonce_replay` |
| D-04 | AT-07 | gateway sửa body (giữ digest) | 401 | `content_digest_mismatch` |
| D-05 | AT-07 | sửa body + tính lại Content-Digest | 401 | `signature_invalid` |
| D-06 | AT-07 | sửa `X-User: alice → mallory` | 401 | `signature_invalid` |
| D-07 | AT-07 | chèn `X-User` vào request ký không có header này | 401 | `signature_incomplete` |
| D-08 | AT-06 | chỉ JWT-SVID đánh cắp (bearer) | 401 | `signature_missing` |
| D-09 | AT-06 | JWT + chứng chỉ, bỏ chữ ký | 401 | `signature_missing` |
| D-10 | AT-06 | pod `rogue`: JWT + chứng chỉ order-svc, ký bằng khóa khác | 401 | `signature_invalid` |
| D-11 | AT-06 | report-svc: JWT order-svc, ký đúng bằng SVID report-svc | 401 | `spiffe_id_not_allowed` |
| D-12 | — | order-svc ký đúng nhưng JWT-SVID aud = report-svc | 401 | `jwt_audience_mismatch` |
| D-13 | AT-05 | ký bằng SVID order-svc (SPIRE) đã hết hạn | 401 | `cert_expired` |
| D-14 | AT-03 | ký bằng chứng chỉ CA tự dựng | 401 | `chain_untrusted` |
| D-15 | sai trust domain | ký bằng chứng chỉ `evil.lab` | 401 | `chain_untrusted` |
| D-16 | AT-01 | pod `rogue`, request không ký qua Kourier | 401 | `signature_missing` |
| D-17 | AT-06 | pod `rogue` phát lại D-02 (pod khác) | 401 | `nonce_replay` |
| D-18 | AT-06 | request bắt được, chưa gửi, phát sau 95 s | 401 | `signature_expired` |

Ghi chú về cách đo:
- Ca TLS ghép với sự kiện `authn` của service đích trong khoảng thời gian của chính ca (pod tấn công và service cùng node wk-01, cùng đồng hồ); ca RFC 9421 ghép theo `trace_id` (traceparent không thuộc chữ ký, không đổi khi proxy chuyển) + thời gian ([report.py](../../scripts/gd3/report.py)).
- "Gateway bị chiếm" được mô phỏng bằng công cụ [attack.py](../../scripts/gd3/attack.py) chạy trong pod gateway (dùng đúng đường gateway → Kourier), với request do order-svc ký thật (`python -m trustkit.cli sign` trong pod order-svc). Công cụ tấn công không nằm trong image.
- SVID hết hạn (C-08, D-13) là SVID thật của order-svc do SPIRE Server ký bằng `spire-server x509 mint -ttl 30s` (quyền quản trị, chỉ dùng trong test); C-07 là đối chứng cùng chứng chỉ khi còn hạn, nên lý do từ chối chỉ là hết hạn. Khóa của SVID mint chỉ đi qua biến môi trường của lệnh exec, không ghi vào bằng chứng.

### 5.3 Tự nạp lại SVID trong cụm

Bằng chứng: [rotation-20261210T093540Z.txt](evidence/rotation-20261210T093540Z.txt) (`make gd3-rotation`, pod khởi động 09:06:33Z, `restartCount` 0).

| Service | SVID xoay (serial cũ → mới) | Lúc | % TTL | SSLContext server nạp lại |
|---|---|---|---|---|
| order-svc | `2f029afa…` → `c8da4a41…` | 09:35:06Z | 47,6 % | cùng ms (generation 2) |
| gateway | `d66b837c…` → `3c8a14f2…` | 09:34:35Z | 46,7 % | cùng ms |
| report-svc | `ec88b01e…` → `d63d3ebf…` | 09:34:25Z | 46,4 % | cùng ms |

Phía bên kia thấy danh tính mới ngay ở kết nối mới, cùng tiến trình: trước xoay (09:06–09:16) order-svc gọi bằng serial `2f029afa…`; sau xoay (09:35:56) payment-svc ghi `transport_serial = c8da4a41…` cho order-svc (`authn = mtls+httpsig`), order-svc thấy gateway trình `3c8a14f2…`, gateway thấy order-svc trình `c8da4a41…` (HTTP 201). Không pod nào khởi động lại. payment-svc trên Knative không sống đủ lâu để xoay (scale-to-zero); mỗi pod mới nhận SVID mới.

### 5.4 Đường trực tiếp khi payment-svc ở 0 pod

Bằng chứng: [coldwake-20261210T091049Z.txt](evidence/coldwake-20261210T091049Z.txt) (`make gd3-coldwake`). Sau khi Knative thu payment-svc về 0 pod: order-svc kết nối `payment-svc-mtls` hết giờ (3 s) → gọi `wake_url` qua Kourier (pod Ready sau 4,4 s) → lần thử kết nối mới thứ 1 hết giờ (DNAT chưa cài), lần 2 thành công → **201**, `authn = mtls+httpsig`, tổng 11,5 s.

Các file bằng chứng có mốc 0826–0857Z là lần chạy trên bản build trước (trustkit giống hệt trừ phần thử lại sau wake), cũng đạt 31/31; bản dùng cho báo cáo là các file mốc 0900Z trở đi.

## 6. Image ghim theo digest (AT-02)

- Một [Dockerfile](../../services/Dockerfile) chung: base `python:3.12-slim` **ghim digest** (`python@sha256:5b5fe805…`), lớp thư viện + trustkit dùng chung, mỗi service một lớp `app.py` → 4 image, 4 digest khác nhau. Target `test` chạy pytest trong lúc build.
- [images.lock](../../services/images.lock) giữ `<repo>@sha256:<digest manifest>`; [scripts/gd3/pin.py](../../scripts/gd3/pin.py) ghi digest vào `image:` của [k8s/gd3.yaml](../../services/k8s/gd3.yaml), selector `k8s:container-image` của ClusterSPIFFEID payment-svc và `registry.yaml`. Không còn tag trong manifest.
- Kiểm trong cụm: `containerStatuses.imageID` của pod payment-svc = `ghcr.io/just-vile/nt2205-payment-svc@sha256:80e76a9a…` = selector trong entry SPIRE của pod (verify §1–2). Pod đúng ns + SA + nhãn nhưng chạy image report-svc không nhận SVID (C-12), đúng image thì có (C-13).

## 7. Sai khác so với kế hoạch và lý do

| Kế hoạch / thiết kế GĐ0 | Thực tế | Lý do |
|---|---|---|
| Đẩy image lên GHCR | Image nạp thẳng vào containerd wk-01/wk-02 kèm tham chiếu digest (`ctr images tag … repo@sha256:…`), manifest vẫn ghim `ghcr.io/just-vile/…@sha256:…`, `imagePullPolicy: IfNotPresent` | `docker push` bị GHCR từ chối (`denied`): credential `ghcr.io` trên laptop không có quyền `write:packages`. `make images` tự push và ghim digest registry khi đăng nhập được (§8) |
| identities.md: order-svc → Kourier → payment-svc | order-svc ══mTLS══▶ **gateway** (kết thúc TLS) ──HTTP──▶ Kourier → activator → queue-proxy → payment-svc | Kế hoạch GĐ3 ghi "đi qua gateway kết thúc TLS"; Kourier trong cụm chỉ nghe HTTP. Gateway là điểm kết thúc TLS thật, sau nó là chuỗi proxy HTTP của Knative |
| — | Lần chạy đầu `gd3-rotation`, đường trực tiếp lúc payment-svc ở 0 pod trả 502 | ClusterIP không có endpoint bị kube-proxy DROP (không REJECT) nên kết nối đầu hết giờ sau 15 s; lần thử lại ngay sau wake dùng lại luồng SYN đã có conntrack không NAT. Sửa: `connect_timeout` 3 s, sau wake thử tối đa 7 kết nối mới cách 1 s; test `test_wake_then_retry_when_no_endpoint`, kiểm trong cụm bằng `make gd3-coldwake` (§5.4) |
| payment-svc trên Knative nhận mTLS | Cổng 8443 không khai báo trong ksvc (Knative chỉ cho 1 cổng); Service thường `payment-svc-mtls` trỏ thẳng vào pod; `wake_url` bật pod qua Kourier khi 0 endpoint; `scale-to-zero-pod-retention-period: 5m` | Data plane Knative (activator, queue-proxy) kết thúc HTTP nên mTLS đầu-cuối không đi qua được. Autoscaler không thấy lưu lượng đường trực tiếp (§9) |
| Header §3.3: chỉ `Workload-Certificate` (leaf) | Thêm `Workload-Certificate-Chain` (CA SPIRE + Intermediate, không được ký, không được tin — chỉ để dựng path) | Bundle chỉ có Root; thiếu CA trung gian thì không dựng được path (pytest `test_missing_intermediates`) |
| Thành phần ký §3.3 | Thêm `x-user` (khi có mặt) và tham số `tag="nt2205-s2s"`; header nhạy cảm có mặt mà không được ký → từ chối | AT-07 sửa/chèn X-User; `tag` để chọn đúng chữ ký của ứng dụng |
| `@target-uri` | URI logic của bên nhận (registry `logical_uri`) | Proxy viết lại Host/scheme |
| Thư viện `cryptography` cho X.509 | Path validation ở lớp ứng dụng dùng pyOpenSSL (OpenSSL) | Bộ xác minh của `cryptography` 51 từ chối chain có name constraint kiểu URI ("unsupported name constraint") |
| FastAPI | Starlette (nền của FastAPI) + uvicorn `ssl_context_factory` + `H11Protocol` con | Cần gắn danh tính peer theo kết nối vào request; không cần phần còn lại của FastAPI |
| Nhóm trao đổi khóa M5: X25519, secp256r1 | Danh sách mặc định của OpenSSL 3.5.9 | Python 3.12 không có API đặt danh sách nhóm TLS 1.3 (chỉ `set_ecdh_curve` một nhóm). OpenSSL 3.5 mặc định ưu tiên `X25519MLKEM768`; nhóm thực tế chưa đo (Python không báo) — để GĐ6/GĐ7 (tcpdump / Track J) |
| — | Probe GĐ2 chỉ còn sts | 4 service còn lại đã là service thật cùng tên/SA/volume; `platform/deploy.sh probes` lọc theo ns `security`. Service thật giữ `/svid`, `/chain.pem`, `/bundle.pem` và sự kiện `svid_issued`/`svid_rotated` cùng định dạng probe nên `make gd2-verify`, `gd2-rotation` vẫn chạy |
| — | Ca đối chứng `pay-right-image` của `make gd2-tests` (image probe `dev.local/…:gd2`) không còn nhận SVID | Selector payment-svc nay ghim digest image payment-svc thật — đúng chủ đích; AT-02 lặp lại với image GĐ3 ở C-12/C-13 |

## 8. Việc cần làm tay

1. **Push image lên GHCR**: `docker login ghcr.io -u just-vile` bằng Personal Access Token có `write:packages` (và `read:packages`), rồi `make images && make gd3-deploy`. Digest registry có thể khác digest nạp containerd (Docker tạo manifest mới khi push), script tự ghim lại. Package GHCR mặc định là private: hoặc chuyển sang public (image không chứa secret), hoặc tạo `imagePullSecret` chỉ có `read:packages` cho ns `shop`, `edge`.
2. Nếu dựng lại lab (`make rebuild`): bước `gd3.sh images` nạp lại image vào containerd của node mới.

## 9. Rủi ro và giới hạn còn lại

- **Python `ssl` không có callback kiểm tra trong handshake**: với peer sai ID, handshake TLS 1.3 hoàn tất rồi kết nối mới bị đóng; không byte ứng dụng nào được xử lý. Phía client chỉ thấy "Server disconnected" (không có TLS alert mang lý do); lý do nằm trong log server.
- **Cache nonce nằm trong RAM của từng replica.** payment-svc `max-scale: 3`: request bắt được có thể phát lại *một lần* tới replica khác trong cửa sổ ≤ 90 s. D-18 cho thấy cửa sổ thời gian vẫn chặn sau đó. Giảm thiểu ở GĐ5: khóa idempotency (`order_id` duy nhất trong PostgreSQL) hoặc cache nonce dùng chung.
- **Gateway/proxy bị chiếm** vẫn chặn, trì hoãn (≤ 60 s) hoặc đổi thứ tự request, và một request bắt được mà chưa chuyển có thể được giao trễ một lần trong cửa sổ. Không sửa hay phát lại được (đúng giả định ở [05-architecture §8](../GD0/05-architecture.md)).
- **Đoạn gateway → Kourier → payment-svc là HTTP trong cụm**: chữ ký bảo đảm toàn vẹn và nguồn gốc, không bảo đảm bí mật. Hướng xử lý: Knative system-internal-tls (cần cert-manager), hoặc chỉ dùng đường trực tiếp cho dữ liệu nhạy cảm.
- **Autoscaler Knative không đếm lưu lượng mTLS trực tiếp**: pod có thể bị thu về 0 khi chỉ có lưu lượng trực tiếp (sau 5 phút giữ lại); request kế tiếp chịu thêm một lần wake (cold start ~5 s, GĐ2 §6.2). Benchmark GĐ6 cần cố định `min-scale` hoặc đo riêng.
- **Một khóa X.509-SVID cho cả TLS và RFC 9421** (đã chấp nhận ở 07-crypto-design §4).
- Gọi Workload API lấy JWT-SVID / bundle JWT là lời gọi gRPC chặn trong handler async (có cache: JWT tới nửa đời, bundle 60 s).
- Biến `GPG_KEY` trong image là fingerprint khóa công khai ký bản phát hành Python của image gốc, không phải secret (lưu ý cho quét AT-14).

## 10. Đầu vào cho GĐ4

- PEP gọi OPA đặt sau `Runtime.authenticate()` — đã có `caller` (SPIFFE ID đã xác thực), `authn` (mtls / httpsig), `trace_id`.
- Header `Authorization` (token ủy quyền của STS) đã nằm trong danh sách "ký nếu có mặt" của RFC 9421; `cnf.x5t#S256` của token so với `Auth.signature.x5t` (đường proxy) hoặc `PeerInfo.x5t` (đường trực tiếp).
- gateway thêm listener TLS server cho client bên ngoài + token Keycloak (registry: `gateway.allowed_callers`).
- sts: thay probe bằng service thật dùng cùng trustkit (`allowed_callers: [order-svc]`).
