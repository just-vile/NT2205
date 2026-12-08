# Danh sách SPIFFE ID (chốt GĐ0)

Trust domain duy nhất: `spiffe://nt2205.lab`. Mọi quyết định tin cậy dựa vào SPIFFE ID, không dựa vào IP, namespace hay node (I1).

Định dạng ID: `spiffe://nt2205.lab/ns/<namespace>/sa/<service-account>`. Mỗi logical service có **một** service account riêng; không service nào dùng chung service account hay credential với service khác (I6).

## 1. Danh tính được cấp

| # | Service | SPIFFE ID | Namespace / SA | Selector đăng ký (k8s workload attestor) | Quyền chính |
|---|---|---|---|---|---|
| 1 | order-svc | `spiffe://nt2205.lab/ns/shop/sa/order-svc` | shop / order-svc | `k8s:ns:shop`, `k8s:sa:order-svc` | Gọi payment-svc thay mặt người dùng (qua token ủy quyền); đọc đơn hàng |
| 2 | payment-svc (Knative) | `spiffe://nt2205.lab/ns/shop/sa/payment-svc` | shop / payment-svc | `k8s:ns:shop`, `k8s:sa:payment-svc`, `k8s:container-image:<image>@sha256:<digest>` | Ghi bảng `payments`; wrap/unwrap DEK bằng `payments-kek` |
| 3 | report-svc | `spiffe://nt2205.lab/ns/shop/sa/report-svc` | shop / report-svc | `k8s:ns:shop`, `k8s:sa:report-svc` | Chỉ đọc số liệu tổng hợp; **đối chứng**: bị từ chối khi gọi payment-svc và khi dùng KEK |
| 4 | sts | `spiffe://nt2205.lab/ns/security/sa/sts` | security / sts | `k8s:ns:security`, `k8s:sa:sts` | Phát token ủy quyền RFC 8693, ký bằng khóa `sts-signing` trong Vault Transit |
| 5 | gateway | `spiffe://nt2205.lab/ns/edge/sa/gateway` | edge / gateway | `k8s:ns:edge`, `k8s:sa:gateway` | Kết thúc TLS từ client, chuyển tiếp ngữ cảnh đã ký; không có quyền nghiệp vụ |

Ghi chú:

- payment-svc thêm selector image digest để kiểm thử AT-02 (pod dùng đúng service account nhưng image khác thì không nhận SVID). Digest cụ thể chốt khi build image ở GĐ3; manifest ghim image theo digest.
- Entry khai báo bằng `ClusterSPIFFEID` trong `platform/identities/` (GĐ2), không tạo bằng lệnh tay.
- Namespace `rogue` (kẻ tấn công trong cụm) **không** có `ClusterSPIFFEID` nào khớp, nên pod ở đó không nhận được SVID.
- SPIRE Agent dùng node attestation `k8s_psat`; `aws_iid` chỉ là phương án so sánh (xem [05-architecture.md](05-architecture.md) §10).

## 2. Ánh xạ route → danh tính mong đợi (service registry)

Bên gọi phải biết trước danh tính chính xác của bên bị gọi; bên bị gọi phải biết trước danh sách bên gọi được phép. Không chấp nhận "bất kỳ SVID hợp lệ nào của nt2205.lab".

| Bên gọi | Route | Danh tính bên bị gọi mong đợi | Cơ chế xác thực | Ghi chú |
|---|---|---|---|---|
| gateway | `order-svc.shop.svc:8443` | `…/ns/shop/sa/order-svc` | mTLS X.509-SVID | Kèm token người dùng (Keycloak) |
| order-svc | `sts.security.svc:8443` | `…/ns/security/sa/sts` | mTLS + JWT-SVID (aud = sts) | Token exchange RFC 8693 |
| order-svc | `payment-svc.shop.svc:8443` (đường trực tiếp) | `…/ns/shop/sa/payment-svc` | mTLS + token ủy quyền | Track C, F |
| order-svc | `payment-svc.shop.example` qua Kourier (đường có proxy) | `…/ns/shop/sa/payment-svc` | RFC 9421 + JWT-SVID (aud = payment-svc) + token ủy quyền | Track D: proxy kết thúc TLS |
| payment-svc | Vault `vault.security.svc:8200` | Vault server cert (Vault PKI) | JWT-SVID (aud = `vault`) → Vault token | Transit, Database engine |
| report-svc | `report-db` (chỉ đọc view tổng hợp) | — | Credential DB động | Đối chứng least privilege |

## 3. Ma trận gọi được phép (đầu vào cho policy OPA ở GĐ4)

| Caller \ Callee | order-svc | payment-svc `POST /payments` | payment-svc `GET /payments/{id}` | sts `/token` | Vault `payments-kek` |
|---|---|---|---|---|---|
| gateway | ✅ | ❌ | ❌ | ❌ | ❌ |
| order-svc | — | ✅ (chỉ với token ủy quyền, scope `payments:create`) | ✅ (scope `payments:read`) | ✅ | ❌ |
| payment-svc | ❌ | — | — | ❌ | ✅ encrypt / decrypt / rewrap |
| report-svc | ❌ | ❌ (AT-08) | ❌ | ❌ | ❌ (AT-12) |
| sts | ❌ | ❌ | ❌ | — | ❌ (chỉ dùng `sts-signing`) |
| pod trong `rogue` | ❌ không có SVID (AT-01) | ❌ | ❌ | ❌ | ❌ |

## 4. Bản máy đọc được

Cùng nội dung ở dạng YAML: [platform/identities/registry.yaml](../../platform/identities/registry.yaml). Thư viện `trustkit` (GĐ3) và policy Rego (GĐ4) đọc file này thay vì viết cứng ID trong code.
