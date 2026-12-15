# bench/ — benchmark k6 (GĐ6)

Đo độ trễ của từng lớp bảo mật bằng k6 1.4.2, image ghim digest. k6 chạy trong pod trên cp-01, máy chủ đo chạy trên wk-01. Có năm cấu hình. Bốn cấu hình đầu theo đúng kế hoạch. Cấu hình thứ năm là mTLS với một lần bắt tay cho mỗi request, thêm vào để tách riêng chi phí bắt tay. Ngoài ra đo cold start Knative có và không có SVID. Kết quả nằm ở [evidence/D8_perf.csv](../evidence/D8_perf.csv) và các biểu đồ trong [docs/GD6/evidence/](../docs/GD6/evidence/).

```bash
make gd6-bench      # khởi động 10 s mỗi cấu hình, rồi 3 vòng × 5 cấu hình (xen kẽ) × 60 s ở 20 req/s
make gd6-cold       # 8 lần cold start cho mỗi biến thể (Knative về 0 pod rồi gửi 1 request)
make gd6-report     # D8_perf.csv + bench-latency-*.png, bench-coldstart-*.png, at13-timeline-*.png
make gd6-down       # xóa pod đo, ksvc, ConfigMap, namespace bench
```

| Cấu hình | Request | Kiểm tra phía máy chủ |
|---|---|---|
| `p0` | HTTP :8080 + `x-api-key` | IP thuộc 10.42.0.0/16 + API key dùng chung (giống P0) |
| `mtls` | HTTPS :8443, kết nối được giữ lại | mTLS SPIFFE, TLS 1.3, exact ID |
| `mtls_new` | như trên, `noConnectionReuse` | như trên, bắt tay mới cho mỗi request |
| `authz` | + Bearer token Keycloak (alice) | + RS256/JWKS, aud = order-svc, OPA P1 |
| `full` | đổi token ở sts (RFC 8693), rồi gọi payment-svc | + token ủy quyền ES256 (Vault Transit), cnf = cert bên gọi, jti chỉ dùng một lần, OPA P4 |

| File | Vai trò |
|---|---|
| `server.py` | Máy chủ đo. Dùng cùng image và ngăn xếp với service thật (uvicorn + Starlette + trustkit), phần nghiệp vụ để trống. Pod mang SA và nhãn của order-svc hoặc payment-svc nên SPIRE cấp đúng SVID. Pod không bao giờ Ready, nên không lọt vào Service thật. |
| `cold.py` | Ứng dụng cold start. `WAIT_SVID=1` thì chờ Workload API cấp SVID rồi mới mở cổng (như trustkit); `WAIT_SVID=0` thì mở cổng ngay. |
| `k6/bench.js` | Kịch bản k6 (constant-arrival-rate). Trend `e2e_ms` đo toàn bộ một thao tác; với `full` là đổi token cộng gọi. |
| `remote.sh` | Chạy trên cp-01: `up` / `run CFG RUN RATE DUR` / `cold N` / `down`. Credential dùng khi đo gồm SVID mint TTL 20 phút, JWT-SVID actor 5 phút (sts từ chối TTL dài hơn) và token alice. Chúng chỉ nằm trong emptyDir của pod k6, không bao giờ được in ra. |
| `report.py` | Tổng hợp dữ liệu thô JSONL thành D8 và biểu đồ. Thanh trong biểu đồ là trung bình 3 lần chạy, vạch sai số là min–max giữa các lần chạy. |
