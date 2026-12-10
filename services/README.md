# services/ — mã Python (GĐ1–GĐ5)

- `p0/` — **baseline P0** (GĐ1): order/payment/report-svc dùng API key tĩnh dùng chung, connection string DB trong biến môi trường, tin theo IP nội bộ. Điểm yếu cố ý W1–W7 liệt kê ở đầu [p0/app.py](p0/app.py). `make p0-image` build và nạp image, `make p0-smoke` chạy luồng đặt hàng + minh họa điểm yếu.
- `svid-probe/` — **identity probe** (GĐ2): chạy dưới service account của 5 service, nhận X.509-SVID qua SPIFFE CSI + Workload API (py-spiffe), in SPIFFE ID, đo thời gian cấp và ghi mỗi lần xoay vòng (JSON lines). Từ GĐ3 chỉ còn probe của sts được triển khai.
- `trustkit/` — **thư viện xác thực S2S** (GĐ3, Track C + D):
  - [tls.py](trustkit/trustkit/tls.py): SSLContext chỉ TLS 1.3, CERT_REQUIRED hai phía, trust store = bundle `nt2205.lab` (X509_STRICT, không PARTIAL_CHAIN), khóa nạp qua memfd; kiểm **exact SPIFFE ID** ngay sau handshake (lớp con `SSLObject`/`SSLSocket`), đổi SSLContext cho kết nối mới khi SVID xoay vòng (callback SNI).
  - [httpsig.py](trustkit/trustkit/httpsig.py): RFC 9421 (`ecdsa-p256-sha256`, khóa X.509-SVID) + Content-Digest + JWT-SVID gắn với chứng chỉ ký, nonce 128 bit, cửa sổ 60 s.
  - [certs.py](trustkit/trustkit/certs.py), [jwtsvid.py](trustkit/trustkit/jwtsvid.py), [source.py](trustkit/trustkit/source.py), [server.py](trustkit/trustkit/server.py), [client.py](trustkit/trustkit/client.py), [service.py](trustkit/trustkit/service.py), [cli.py](trustkit/trustkit/cli.py).
  - Test: [trustkit/tests/](trustkit/tests/) — 78 test (PKI giả lập cùng hình dạng chuỗi thật), `make test`.
- `order-svc/`, `payment-svc/` (Knative), `report-svc/` (đối chứng), `gateway/` (proxy kết thúc TLS) — GĐ3; một [Dockerfile](Dockerfile) chung (target `test`, `service`), thư viện ghim ở [requirements.txt](requirements.txt), manifest [k8s/gd3.yaml](k8s/gd3.yaml) ghim image theo digest ([images.lock](images.lock), `make images`).
- `sts/` (RFC 8693) — GĐ4.

Danh tính mong đợi, allowed_callers và route đọc từ [platform/identities/registry.yaml](../platform/identities/registry.yaml) (ConfigMap `nt2205-registry`), không viết cứng trong code.
