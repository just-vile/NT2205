# services/ — mã Python (GĐ1–GĐ5)

- `p0/` — **baseline P0** (GĐ1): order/payment/report-svc dùng API key tĩnh dùng chung, connection string DB trong biến môi trường, tin theo IP nội bộ. Điểm yếu cố ý W1–W7 liệt kê ở đầu [p0/app.py](p0/app.py). `make p0-image` build và nạp image, `make p0-smoke` chạy luồng đặt hàng + minh họa điểm yếu.
- `svid-probe/` — **identity probe** (GĐ2): chạy dưới service account của 5 service, nhận X.509-SVID qua SPIFFE CSI + Workload API (py-spiffe), in SPIFFE ID, đo thời gian cấp và ghi mỗi lần xoay vòng (JSON lines). `make probe-image`, manifest [svid-probe/k8s/probes.yaml](svid-probe/k8s/probes.yaml). GĐ3 thay bằng service thật cùng tên/service account.
- `trustkit/` — thư viện mTLS TLS 1.3 + kiểm tra exact SPIFFE ID + RFC 9421 (GĐ3)
- `order-svc/`, `payment-svc/` (Knative), `report-svc/` (đối chứng), `sts/` (RFC 8693), `gateway/` (GĐ3–GĐ5)

Danh tính mong đợi đọc từ [platform/identities/registry.yaml](../platform/identities/registry.yaml), không viết cứng trong code.
