# Pha 4 — Security Requirements (SR) chốt để hiện thực

Bản chốt ở GĐ0. Nội dung Pha 4 gốc giữ nguyên; tài liệu này cố định **mã SR**, **tiêu chí kiểm chứng** và **liên kết mối đe dọa** để dùng xuyên suốt ma trận truy vết ([traceability.csv](traceability.csv)), test và báo cáo. Nếu bản Pha 4 gốc dùng mã khác, bảng này là bản dùng cho hiện thực.

Quy ước mức độ: **M** = bắt buộc (7 track A, B, C, D, E, F, H); **O** = mở rộng (Track I, J), làm nếu còn thời gian.

## 1. Danh mục mối đe dọa dùng để truy vết

Tóm tắt từ Pha 3 (mục 12 của đặc tả Topic 26), bổ sung T-15 đến T-17 cho hạ tầng AWS ([aws-trust-addendum.md](aws-trust-addendum.md)).

| ID | Mối đe dọa | Năng lực kẻ tấn công | Tài sản bị ảnh hưởng |
|---|---|---|---|
| T-01 | Tin ngầm theo IP/subnet: pod lạ cùng mạng gọi thẳng service | Chạy pod trong namespace `rogue` của cụm | payment-svc, dữ liệu thanh toán |
| T-02 | Pod mạo danh service bằng cách dùng service account của service khác | Tạo pod với SA `order-svc` nhưng image khác | SVID của order-svc |
| T-03 | Chứng chỉ giả do CA ngoài ký, đúng định dạng SPIFFE ID | Tự dựng CA, ký cert có URI SAN `spiffe://nt2205.lab/...` | Kênh S2S |
| T-04 | Service hợp lệ giả làm service khác (chain hợp lệ, sai ID) | Có SVID hợp lệ của report-svc | Kênh S2S, quyền của order-svc |
| T-05 | Dùng lại credential đã hết hạn / revision cũ | Giữ bản sao SVID cũ | Kênh S2S |
| T-06 | Đánh cắp bearer token (JWT-SVID) và phát lại | Đọc được token từ log/pod khác | payment-svc |
| T-07 | Proxy/gateway bị chiếm sửa body, header, mất danh tính đầu cuối | Kiểm soát Kourier/gateway | Tính toàn vẹn request |
| T-08 | Đã xác thực nhưng vượt quyền | Có SVID hợp lệ của report-svc | `POST /payments` |
| T-09 | PDP ngừng hoạt động khiến PEP mặc định cho phép | Làm OPA không phản hồi | Mọi tài nguyên được bảo vệ |
| T-10 | Khuếch đại quyền qua ủy quyền / forward nguyên token người dùng | order-svc bị chiếm hoặc cấu hình sai | Quyền của người dùng |
| T-11 | Chính sách khóa quá rộng: service khác dùng được KEK | Có SVID hợp lệ của report-svc | `payments-kek`, DEK |
| T-12 | Secret tĩnh nằm trong image, biến môi trường, repo | Đọc image/repo | Credential DB, API key |
| T-13 | Danh tính bị lộ nhưng không thu hồi kịp | Chiếm payment-svc | Mọi quyền của payment-svc |
| T-14 | Audit chỉ theo IP, hoặc log bị sửa | Quyền ghi log / sau autoscale | Bằng chứng |
| T-15 | Pod lạm dụng metadata service (IMDS) lấy credential/IID của máy | Pod trong cụm gọi 169.254.169.254 | Danh tính nền tảng AWS |
| T-16 | Chiếm tài khoản AWS / đọc snapshot EBS | Credential IAM bị lộ | Datastore SPIRE, storage Vault, dữ liệu DB |
| T-17 | Lộ khóa Root/Intermediate CA hoặc khóa unseal Vault | Chiếm laptop hoặc Vault | Toàn bộ trust domain |
| T-18 | (O) Tin ngầm issuer của trust domain khác | Kiểm soát `partner.lab` | Trust domain nt2205.lab |
| T-19 | (O) Thu trước, giải mã sau (store-now-decrypt-later) lưu lượng transport | Ghi lại lưu lượng, có máy tính lượng tử trong tương lai | Dữ liệu thanh toán khi truyền |

## 2. Security Requirements

| SR | Yêu cầu (phát biểu kiểm chứng được) | Invariant | Mối đe dọa | Mức | Tiêu chí kiểm chứng | Test |
|---|---|---|---|---|---|---|
| **SR-01** | Mọi request tới service/tài nguyên được bảo vệ phải mang credential workload hợp lệ của trust domain `nt2205.lab`; không quyết định nào (xác thực, phân quyền, cấp khóa) dùng IP nguồn, subnet, hostname hay node làm điều kiện cho phép. | I1 | T-01 | M | Pod không có SVID cùng subnet bị từ chối ở handshake; grep policy/code không có điều kiện IP | AT-01 |
| **SR-02** | Workload chỉ nhận SVID khi bằng chứng runtime (namespace + service account, + image digest với payment-svc) khớp entry đăng ký; node phải được attest trước (`k8s_psat`). | I2 | T-02 | M | Pod đúng SA nhưng sai image không nhận SVID; pod ở `rogue` không nhận SVID | AT-02, AT-01 |
| **SR-03** | Không có credential dài hạn trong image, biến môi trường hay repo. TTL tối đa: X.509-SVID 1 giờ, JWT-SVID 5 phút, token ủy quyền 2 phút, lease DB 15 phút, Vault token của service 10 phút. | I3 | T-05, T-12 | M | gitleaks/trufflehog trên repo + image: 0 phát hiện; đo TTL thực tế trong D2 | AT-05, AT-14 |
| **SR-04** | Hai bên của mọi kênh S2S xác thực lẫn nhau bằng X.509-SVID qua TLS 1.3; mỗi bên kiểm tra chain về trust bundle của `nt2205.lab`, thời hạn, và **khớp chính xác** SPIFFE ID mong đợi theo service registry (không chỉ kiểm tra CA). | I2, I6, I9 | T-03, T-04 | M | Cert do CA lạ ký, sai ID, sai trust domain, hết hạn đều bị từ chối trước khi xử lý dữ liệu ứng dụng | AT-03, AT-04, AT-05 |
| **SR-05** | Credential lớp ứng dụng có giá trị cao phải kèm bằng chứng sở hữu khóa (PoP); request phát lại hoặc gửi từ workload khác bị từ chối. | I4 | T-06 | M | JWT-SVID đánh cắp dùng từ pod khác bị từ chối; nonce lặp bị từ chối | AT-06 |
| **SR-06** | Danh tính bên gọi và toàn vẹn request (method, target, body, header quan trọng) được bảo toàn đầu cuối qua proxy/gateway kết thúc TLS; backend không tin header danh tính do proxy chèn. | I4, I10 | T-07 | M | Sửa body hoặc header `X-User` tại gateway → backend từ chối | AT-07 |
| **SR-07** | Phân quyền tách khỏi xác thực: PEP trong mỗi service hỏi PDP với (caller SPIFFE ID, resource, action, tenant, context) cho mọi request; PDP lỗi/timeout → từ chối (fail-closed); quyết định ghi kèm `policy_version` và lý do. | I5 | T-08, T-09 | M | report-svc có SVID hợp lệ bị Deny ở `POST /payments`; tắt OPA → 100% request bị từ chối | AT-08, AT-09 |
| **SR-08** | Mỗi logical service có danh tính, policy, role DB và quyền khóa riêng; không chia sẻ service account, key hay credential giữa các service khác chức năng. | I6 | T-08, T-11 | M | Bảng quyền (identities.md §3) khớp policy thực tế; thử chéo quyền đều bị từ chối | AT-08, AT-12 |
| **SR-09** | Khi hành động thay người dùng, token downstream phải tách `sub` (người dùng) và `act` (service), `aud` đúng một service đích, `scope` ⊆ scope gốc, TTL ≤ 2 phút, gắn với khóa của actor; không forward nguyên token người dùng. | I7 | T-10 | M | Forward token gốc bị từ chối (sai aud, thiếu act); xin scope rộng hơn/đổi aud bị STS từ chối; token dùng từ pod khác bị từ chối | AT-10, AT-11 |
| **SR-10** | Dữ liệu thanh toán lưu trữ được mã hóa xác thực theo envelope encryption; chỉ payment-svc được wrap/unwrap DEK bằng `payments-kek`, và mỗi ciphertext gắn với ngữ cảnh bản ghi (payment_id, tenant). | I6 | T-11, T-16 | M | report-svc gọi Transit decrypt → 403; đổi ngữ cảnh/hoán đổi ciphertext giữa hai bản ghi → giải mã thất bại | AT-12 |
| **SR-11** | Credential và khóa xoay vòng không gây gián đoạn và không cần sửa code hay phân phối secret thủ công: SVID xoay ở 1/2 TTL và nạp lại nóng; KEK xoay được, dữ liệu cũ vẫn giải mã được và rewrap được. | I8 | T-05, T-13 | M | Trong lúc tải k6 liên tục, SVID đổi serial mà tỷ lệ lỗi = 0; sau rotate KEK, bản ghi cũ đọc được | D2, diễn tập xoay vòng |
| **SR-12** | Thu hồi danh tính có thời gian giới hạn: sau khi xóa entry của một service, mọi request mới của nó bị từ chối trong thời gian ≤ TTL của SVID (mục tiêu ≤ 5 phút khi diễn tập với TTL rút ngắn). | I8 | T-13 | M | Đo revocation-to-deny trong D2/D7 | AT-13 |
| **SR-13** | Mọi hành động quan trọng tạo bản ghi audit truy vết được về danh tính: `spiffe_id`, `svid_serial`, `subject`/`actor`, `policy_version`, `key_version`, `trace_id`; log có tính chống sửa (phát hiện được xóa/sửa/chèn bản ghi). | I10 | T-14 | M | Tái dựng chuỗi user → order-svc → payment-svc → KEK từ log; sửa 1 bản ghi → kiểm tra chuỗi băm báo lỗi | D4, D5, D6, test chuỗi băm |
| **SR-14** | Trust anchor được bảo vệ: khóa Root CA không bao giờ lên AWS và không xuất được khỏi token; Intermediate bị giới hạn (pathlen, name constraints về `nt2205.lab`); khóa unseal Vault chia Shamir 3/5, giữ ngoài AWS. | — (F0) | T-16, T-17 | M | `openssl verify` chain; kiểm tra extension; kiểm tra không có file khóa root/unseal trên EC2/EBS | Kiểm tra cấu hình GĐ1, AT-03 |
| **SR-15** | Workload không lấy được credential hay tài liệu danh tính của máy từ metadata service: IMDSv2 bắt buộc, hop limit 1, không gắn IAM instance profile; namespace ứng dụng cấm `hostNetwork`. | I1, I3 | T-15 | M | Từ pod `rogue`: không lấy được IMDSv2 token; `iam/security-credentials` → 404 từ host | AT-15, gd0-check |
| **SR-16** | (O) Federation với trust domain khác phải tường minh: bundle được pin theo từng trust domain, chỉ ID ngoại được liệt kê mới được chấp nhận. | I9 | T-18 | O | Issuer lạ, trùng namespace, sai audience đều bị từ chối | AT-I1…I3 (Track I) |
| **SR-17** | (O) Đường gateway hỗ trợ trao đổi khóa lai cổ điển + hậu lượng tử; chỉ tuyên bố PQC ở đúng lớp đã đo. | — | T-19 | O | Handshake dùng group X25519MLKEM768, đo byte và độ trễ | Track J |

## 3. Ánh xạ invariant → SR

| Invariant | SR |
|---|---|
| I1 Identity over location | SR-01, SR-15 |
| I2 Service-instance binding | SR-02, SR-04 |
| I3 Short-lived credentials | SR-03, SR-15 |
| I4 Proof of possession | SR-05, SR-06 |
| I5 Authentication ≠ authorization | SR-07 |
| I6 Least privilege per service | SR-04, SR-08, SR-10 |
| I7 Explicit delegation | SR-09 |
| I8 Rotation without outage | SR-11, SR-12 |
| I9 Cross-domain trust is explicit | SR-04 (một trust domain), SR-16 (O) |
| I10 Evidence follows identity | SR-06, SR-13 |

## 4. Giả định khi kiểm chứng

Kết luận cuối sẽ viết theo dạng có phạm vi: *"Với giả định SPIRE Server, Vault, kernel của node và laptop quản trị không bị chiếm, các test AT-01 đến AT-15 hỗ trợ SR-01 đến SR-15."* Các giả định cụ thể nằm trong [aws-trust-addendum.md](aws-trust-addendum.md) §3.
