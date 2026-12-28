# Bảng thuật ngữ

Tài liệu này giải thích các thuật ngữ xuất hiện trong đồ án Topic 26, viết cho người chưa biết gì về dự án. Nên đọc [gioi-thieu-du-an.md](gioi-thieu-du-an.md) trước để biết bức tranh chung.

Mỗi thuật ngữ có hai phần: nghĩa chung, và **trong dự án** (thuật ngữ đó được dùng ở đâu, với tham số nào). Các nhóm được sắp từ nền tảng đến chuyên sâu, nên đọc theo thứ tự nếu bạn mới bắt đầu.

**Mục lục**
1. [Hạ tầng cloud-native](#1-hạ-tầng-cloud-native)
2. [Mật mã cơ bản](#2-mật-mã-cơ-bản)
3. [Chứng chỉ và PKI](#3-chứng-chỉ-và-pki)
4. [Danh tính workload (SPIFFE/SPIRE)](#4-danh-tính-workload-spiffespire)
5. [Xác thực](#5-xác-thực)
6. [Phân quyền và ủy quyền](#6-phân-quyền-và-ủy-quyền)
7. [Khóa và secret (Vault)](#7-khóa-và-secret-vault)
8. [Kiểm toán (audit)](#8-kiểm-toán-audit)
9. [AWS](#9-aws)
10. [Công cụ](#10-công-cụ)
11. [Ký hiệu riêng của đồ án](#11-ký-hiệu-riêng-của-đồ-án)

---

## 1. Hạ tầng cloud-native

| Thuật ngữ | Nghĩa |
|---|---|
| **Microservice** | Cách chia ứng dụng thành nhiều dịch vụ nhỏ, mỗi dịch vụ một việc, gọi nhau qua mạng. **Trong dự án:** 5 dịch vụ `order-svc`, `payment-svc`, `report-svc`, `sts`, `gateway`. |
| **Serverless** | Mô hình chạy code mà không phải quản lý máy chủ. Nền tảng tự bật dịch vụ khi có request và tắt khi rảnh. **Trong dự án:** `payment-svc` chạy serverless trên Knative. |
| **Container / image** | Container là một gói phần mềm chạy cô lập. Image là "bản đóng gói" để tạo ra container. |
| **Digest image** | Mã băm SHA-256 của image, định danh duy nhất một phiên bản image. Khác với tên kiểu `app:latest` có thể bị trỏ sang image khác. **Trong dự án:** image được ghim theo digest trong `services/images.lock`, và SPIRE kiểm digest trước khi cấp danh tính. |
| **Kubernetes (k8s)** | Hệ thống điều phối container: quyết định container chạy ở máy nào, tự khởi động lại khi lỗi, tự tăng giảm số bản sao. |
| **k3s** | Bản Kubernetes gọn nhẹ. **Trong dự án:** cụm k3s gồm 3 máy `cp-01`, `wk-01`, `wk-02`. |
| **Node** | Một máy (ảo hoặc thật) trong cụm Kubernetes. **Trong dự án:** `cp-01` là máy điều khiển; `wk-01` chạy ứng dụng; `wk-02` chạy các thành phần bảo mật (Vault, Keycloak, OPA, sts, PostgreSQL). Tách hai node là quyết định bảo mật có chủ đích. |
| **Pod** | Đơn vị chạy nhỏ nhất của Kubernetes, gồm một hoặc vài container. Mỗi bản sao của một dịch vụ là một pod. |
| **Namespace (ns)** | Vùng tách biệt logic trong cụm. **Trong dự án:** namespace `rogue` chứa pod đóng vai kẻ tấn công. |
| **Service account (SA)** | Danh tính Kubernetes gán cho pod. **Trong dự án:** cặp namespace + service account quyết định SPIFFE ID của dịch vụ. |
| **Instance / bản sao** | Một lần chạy cụ thể của dịch vụ (một pod). Có thể chỉ sống vài giây. Đồ án phân biệt rõ: **dịch vụ ≠ instance ≠ máy chủ**. |
| **Knative** | Nền tảng serverless chạy trên Kubernetes. |
| **Scale-to-zero / cold start** | Scale-to-zero: khi không có request, Knative tắt hết bản sao. Cold start: thời gian chờ khởi động bản sao đầu tiên khi request đến. **Trong dự án:** cold start làm chậm thêm khoảng 4,5 s. |
| **Kourier, activator, queue-proxy** | Các thành phần trung gian của Knative mà request đi qua trước khi tới dịch vụ. Chúng **kết thúc kết nối TLS**, nên mTLS không đi xuyên qua được. Đây là lý do cần thêm chữ ký HTTP (RFC 9421). |
| **Proxy / gateway** | Máy chủ trung gian nhận request rồi chuyển tiếp. **Trong dự án:** `gateway` là cổng vào, đồng thời được coi là một điểm có thể bị chiếm. |
| **Helm** | Công cụ cài ứng dụng lên Kubernetes bằng các gói cấu hình (chart). |

## 2. Mật mã cơ bản

| Thuật ngữ | Nghĩa |
|---|---|
| **Khóa đối xứng** | Một khóa dùng cho cả mã hóa lẫn giải mã. Nhanh, dùng để mã hóa dữ liệu. |
| **Cặp khóa bất đối xứng** | Khóa bí mật (private key) giữ kín, khóa công khai (public key) cho mọi người. Dùng để ký số và trao đổi khóa. |
| **Chữ ký số** | Dùng khóa bí mật để "ký" lên dữ liệu. Ai có khóa công khai cũng kiểm được chữ ký đúng không và dữ liệu có bị sửa không, nhưng không ai giả được chữ ký. |
| **ECDSA, P-256, P-384** | ECDSA là thuật toán chữ ký số trên đường cong elliptic. P-256 và P-384 là hai đường cong chuẩn, cho độ an toàn khoảng 128 bit và 192 bit. **Trong dự án:** Root CA dùng P-384 (sống 10 năm), mọi thứ khác dùng P-256. |
| **ES256** | Ký hiệu chuẩn JOSE cho ECDSA P-256 + SHA-256, dùng để ký JWT. |
| **Ed25519** | Thuật toán chữ ký số nhanh, khóa ngắn. **Trong dự án:** dùng để ký điểm neo của nhật ký kiểm toán. |
| **Hàm băm (hash), SHA-256** | Biến dữ liệu bất kỳ thành chuỗi cố định 32 byte. Đổi một bit đầu vào là kết quả đổi hoàn toàn, và không thể tìm hai đầu vào cho cùng kết quả. |
| **AES-256-GCM, AEAD** | AES-256-GCM là thuật toán mã hóa đối xứng thuộc loại AEAD: vừa giữ bí mật dữ liệu, vừa phát hiện dữ liệu bị sửa. **Trong dự án:** dùng để mã hóa dữ liệu thanh toán. |
| **AAD** | Additional Authenticated Data: dữ liệu không mã hóa nhưng được "gắn" vào bản mã. Giải mã với AAD khác là thất bại. **Trong dự án:** AAD = `nt2205/payments/v1|tenant|payment_id`, nên không thể chép bản mã của bản ghi này sang bản ghi khác. |
| **Nonce** | Số chỉ dùng một lần. Dùng trong mã hóa (để hai lần mã hóa không giống nhau) và trong chống phát lại (để request cũ không dùng lại được). |
| **CSPRNG** | Bộ sinh số ngẫu nhiên an toàn mật mã. **Trong dự án:** mọi khóa, nonce, mật khẩu đều sinh từ CSPRNG (`secrets`, `os.urandom` của Python). |
| **HKDF** | Hàm dẫn xuất khóa: từ một khóa gốc sinh ra nhiều khóa con theo ngữ cảnh. **Trong dự án:** Vault Transit dùng HKDF-SHA256 để sinh khóa con theo từng bản ghi. |
| **Trao đổi khóa, PFS** | Trao đổi khóa: hai bên thống nhất một khóa bí mật qua mạng công khai. PFS (Perfect Forward Secrecy): lộ khóa dài hạn sau này cũng không giải mã được các phiên cũ. |
| **Hậu lượng tử (PQC)** | Mật mã được cho là vẫn an toàn khi có máy tính lượng tử đủ lớn. |
| **ML-KEM, X25519MLKEM768** | ML-KEM là thuật toán trao đổi khóa hậu lượng tử được NIST chuẩn hóa. `X25519MLKEM768` là kiểu **lai**: kết hợp X25519 (cổ điển) với ML-KEM-768, vẫn an toàn nếu một trong hai còn an toàn. **Trong dự án:** TLS giữa các dịch vụ tự dùng kiểu lai này; chi phí thêm 2,3 KB mỗi lần bắt tay. Chỉ phần trao đổi khóa là hậu lượng tử; chữ ký và PKI vẫn là ECDSA. |
| **Shamir secret sharing** | Chia một bí mật thành *n* mảnh, cần ít nhất *k* mảnh mới ghép lại được. Ít hơn *k* mảnh thì không biết gì về bí mật. **Trong dự án:** khóa gốc của Vault chia 5 mảnh, cần 3. |

## 3. Chứng chỉ và PKI

| Thuật ngữ | Nghĩa |
|---|---|
| **PKI** | Public Key Infrastructure: hệ thống cấp, quản lý và thu hồi chứng chỉ. |
| **Chứng chỉ X.509** | "Giấy tờ" điện tử gắn một khóa công khai với một danh tính, được một CA ký xác nhận. |
| **CA (Certificate Authority)** | Bên có quyền ký chứng chỉ, giống cơ quan cấp căn cước. |
| **Root CA** | CA gốc, nơi bắt đầu mọi niềm tin. **Trong dự án:** khóa Root P-384 nằm trên laptop, trong SoftHSM2, **không bao giờ lên AWS**. |
| **Intermediate CA** | CA trung gian do Root ký. Để Root ngoại tuyến được, công việc ký hằng ngày giao cho CA trung gian. **Trong dự án:** Intermediate nằm trong Vault và ký tiếp cho CA của SPIRE. |
| **Chuỗi chứng chỉ (chain)** | Chuỗi chữ ký từ chứng chỉ của dịch vụ ngược lên Root. **Trong dự án:** Root → Vault Intermediate → CA SPIRE → SVID (4 tầng). |
| **Trust anchor / trust bundle** | Trust anchor: chứng chỉ gốc mà một bên tin. Trust bundle: tập các chứng chỉ CA được tin, dùng để kiểm chuỗi. |
| **pathlen** | Giới hạn số tầng CA được phép ở phía dưới. **Trong dự án:** Intermediate `pathlen:1`, CA SPIRE `pathlen:0` (không được tạo thêm CA con). |
| **Name constraints** | Giới hạn tên mà một CA được ký. **Trong dự án:** Intermediate chỉ được ký danh tính trong `nt2205.lab`, nên kể cả khi SPIRE bị chiếm cũng không ký được danh tính ngoài miền. |
| **SAN, URI SAN** | Subject Alternative Name: trường trong chứng chỉ ghi danh tính. URI SAN là danh tính dạng URI. **Trong dự án:** mỗi SVID có đúng một URI SAN là SPIFFE ID. |
| **HSM, SoftHSM2, PKCS#11** | HSM là thiết bị phần cứng giữ khóa, không cho xuất khóa ra ngoài. SoftHSM2 là phần mềm giả lập HSM. PKCS#11 là giao diện chuẩn để dùng HSM. |
| **TTL** | Time To Live: thời gian sống của chứng chỉ, token hay credential. TTL ngắn thì lộ ra cũng nhanh vô dụng. |
| **CRL / OCSP** | Hai cơ chế thu hồi chứng chỉ truyền thống. **Trong dự án:** không dùng; thu hồi bằng cách ngừng gia hạn chứng chỉ TTL ngắn. |

## 4. Danh tính workload (SPIFFE/SPIRE)

| Thuật ngữ | Nghĩa |
|---|---|
| **Workload** | Phần mềm đang chạy cần có danh tính, ở đây là dịch vụ / pod. |
| **Workload identity** | Danh tính của phần mềm (không phải của người). Ý tưởng trung tâm của đồ án: tin dựa trên **danh tính**, không dựa trên **vị trí** (IP, máy). |
| **SPIFFE** | Bộ chuẩn mở về danh tính workload: định dạng tên, định dạng giấy tờ, cách cấp phát. |
| **SPIFFE ID** | Tên danh tính dạng URI. **Trong dự án:** `spiffe://nt2205.lab/ns/<namespace>/sa/<service-account>`. Mỗi dịch vụ có đúng một ID, dù chạy bao nhiêu bản sao. |
| **Trust domain** | Phạm vi tin cậy chung, phần sau `spiffe://`. **Trong dự án:** `nt2205.lab`. |
| **SVID** | SPIFFE Verifiable Identity Document: "thẻ căn cước" chứng minh SPIFFE ID. Có hai loại, xem hai dòng dưới. |
| **X.509-SVID** | SVID dạng chứng chỉ X.509, dùng cho mTLS và ký request. **Trong dự án:** hạn 1 giờ, tự xoay khi qua khoảng nửa thời hạn. |
| **JWT-SVID** | SVID dạng token JWT, dùng khi không đi được bằng chứng chỉ (qua proxy, đăng nhập Vault). **Trong dự án:** hạn 5 phút. |
| **SPIRE** | Phần mềm hiện thực chuẩn SPIFFE, gồm hai phần ở hai dòng dưới. |
| **SPIRE Server** | Bên cấp SVID. **Trong dự án:** chạy trên `cp-01`; khóa CA chỉ nằm trong RAM, sống 24 giờ. |
| **SPIRE Agent** | Chạy trên từng node: kiểm tra pod, rồi giao SVID cho pod qua Workload API. |
| **Attestation** | Quá trình **chứng minh** một node hoặc một pod đúng là cái nó tự nhận trước khi được cấp danh tính. Có hai loại, xem hai dòng dưới. |
| **Node attestation, `k8s_psat`** | Chứng minh node là thành viên cụm. `k8s_psat` dùng token service account do Kubernetes ký. **Trong dự án:** cố ý không dùng `aws_iid` (bằng chứng do AWS cấp), để AWS không trở thành nguồn danh tính. |
| **Workload attestation** | SPIRE Agent hỏi kubelet: pod này thuộc namespace nào, service account nào, image digest nào? Chỉ khi khớp mục đăng ký mới cấp SVID. |
| **Workload API** | Giao diện cục bộ để pod lấy SVID từ SPIRE Agent; pod không cần biết mật khẩu nào. |
| **ClusterSPIFFEID** | Tài nguyên Kubernetes khai báo "pod nào được nhận SPIFFE ID nào". Xóa nó là cách thu hồi danh tính. **Trong dự án:** khai báo nằm trong `platform/identities/`. |
| **OIDC Discovery, JWKS** | Điểm công bố khóa công khai (JWKS) để bên khác kiểm chữ ký JWT-SVID. **Trong dự án:** Vault dùng nó để kiểm JWT-SVID khi dịch vụ đăng nhập. |

## 5. Xác thực

| Thuật ngữ | Nghĩa |
|---|---|
| **Xác thực (AuthN) và phân quyền (AuthZ)** | Xác thực trả lời "bạn là ai?". Phân quyền trả lời "bạn được làm gì?". Đồ án tách bạch hai việc: đã xác thực vẫn phải được phép (invariant I5). |
| **TLS 1.3** | Giao thức mã hóa kết nối mạng (cái "khóa" trong `https`). Đồ án chỉ cho phép TLS 1.3. |
| **mTLS** | Mutual TLS: **cả hai bên** trình chứng chỉ và kiểm chứng chỉ của nhau. TLS thường chỉ có server trình chứng chỉ. |
| **Khớp chính xác (exact ID match)** | Bên nhận chỉ chấp nhận đúng SPIFFE ID nó mong đợi, không chấp nhận "cùng trust domain là được". **Trong dự án:** `payment-svc` chỉ nhận đúng ID của `order-svc`. |
| **trustkit** | Thư viện Python do đồ án tự viết, hiện thực mTLS và RFC 9421. Không dùng service mesh, để logic kiểm tra lộ rõ và kiểm thử được. Nằm ở `services/trustkit/`. |
| **Service mesh (Istio, Linkerd)** | Lớp hạ tầng tự động làm mTLS cho mọi dịch vụ. Đồ án cân nhắc nhưng không dùng (xem dòng trustkit). |
| **JWT** | JSON Web Token: token dạng JSON có chữ ký. Các trường (claim) hay gặp: `iss` (ai phát hành), `sub` (về ai), `aud` (cho ai dùng), `exp` (hết hạn lúc nào), `jti` (mã duy nhất, chống dùng lại), `kid` (khóa nào đã ký). |
| **Bearer token** | Token "ai cầm là dùng được", như vé xem phim. Nguy hiểm khi bị đánh cắp. |
| **Proof of Possession (PoP)** | Token chỉ dùng được khi chứng minh được là **đang giữ khóa bí mật** gắn với nó. Đánh cắp token mà không có khóa thì vô dụng (invariant I4). |
| **RFC 9421 (HTTP Message Signatures)** | Chuẩn ký request HTTP. **Trong dự án:** bên gọi ký request bằng khóa của X.509-SVID và gửi kèm JWT-SVID, để danh tính đi qua được các proxy kết thúc TLS. Hướng tiếp cận theo tinh thần draft IETF WIMSE (chưa phải chuẩn chính thức). |
| **Content-Digest (RFC 9530)** | Header chứa mã băm SHA-256 của body. Được ký cùng request, nên sửa body là bị phát hiện. |
| **Tấn công phát lại (replay)** | Bắt một request hợp lệ rồi gửi lại. **Trong dự án:** chặn bằng `created`, `expires` (cửa sổ 60 s) và nonce 128 bit. |
| **Lệch đồng hồ (clock skew)** | Sai khác giờ giữa các máy. Kiểm hạn token phụ thuộc giờ nên đồ án cho phép lệch tối đa 30 s. |

## 6. Phân quyền và ủy quyền

| Thuật ngữ | Nghĩa |
|---|---|
| **PEP** | Policy Enforcement Point: điểm **thực thi** quyết định, nằm trong mỗi dịch vụ, chặn hoặc cho request đi qua. |
| **PDP** | Policy Decision Point: nơi **ra quyết định** cho phép hay từ chối. **Trong dự án:** PDP là OPA. |
| **OPA, Rego** | OPA (Open Policy Agent) là bộ máy chính sách. Rego là ngôn ngữ viết chính sách cho OPA. **Trong dự án:** chính sách nằm ở `policies/`, có version và test. |
| **ABAC** | Attribute-Based Access Control: phân quyền theo thuộc tính (danh tính bên gọi, người dùng, tài nguyên, hành động, tenant…). |
| **Fail-closed** | Khi không hỏi được PDP (OPA chết) thì **từ chối hết**, thay vì cho qua hết. |
| **`policy_version`** | Phiên bản chính sách đã ra quyết định, ghi vào mọi log để truy vết. |
| **Least privilege** | Đặc quyền tối thiểu: mỗi dịch vụ chỉ có đúng quyền nó cần (invariant I6). |
| **Tenant** | Khách hàng / đơn vị sở hữu dữ liệu. Dữ liệu của tenant này không được lộ cho tenant khác. |
| **Keycloak** | Máy chủ đăng nhập cho **người dùng**, phát token người dùng. **Trong dự án:** realm `nt2205`, người dùng mẫu `alice`, `bob`. |
| **OAuth 2.0, OIDC** | Các chuẩn đăng nhập và cấp token phổ biến mà Keycloak hiện thực. |
| **Ủy quyền (delegation)** | Dịch vụ hành động **thay mặt** người dùng. Cần phân biệt "order-svc tự làm" với "order-svc làm thay alice". |
| **Token exchange (RFC 8693)** | Chuẩn đổi token: đưa token người dùng vào, nhận về token mới hẹp hơn dành cho bước tiếp theo. |
| **sts** | Security Token Service: dịch vụ đổi token do đồ án tự viết theo RFC 8693. Token mới hạn 120 s, ký bằng khóa trong Vault. Token gốc của người dùng **không bao giờ** được chuyển tiếp xuống `payment-svc`. |
| **`sub` / `act`** | Trong token ủy quyền: `sub` là người dùng (người được phục vụ), `act.sub` là dịch vụ đang hành động thay. |
| **Scope** | Phạm vi quyền ghi trong token. Token ủy quyền chỉ được có scope **hẹp hơn hoặc bằng** token gốc. |
| **`cnf`, `x5t#S256`** | Trường "confirmation" gắn token với khóa của bên giữ token. `x5t#S256` là mã băm chứng chỉ SVID của `order-svc`, nên chỉ `order-svc` dùng được token đó. |

## 7. Khóa và secret (Vault)

| Thuật ngữ | Nghĩa |
|---|---|
| **Secret** | Thông tin bí mật: mật khẩu, khóa API, khóa mã hóa. |
| **Vault** | Phần mềm quản lý khóa và secret (HashiCorp). **Trong dự án:** Vault giữ CA Intermediate, khóa mã hóa (Transit), cấp mật khẩu DB tạm, và ký token của sts. |
| **Seal / unseal** | Khi khởi động, Vault ở trạng thái "niêm phong", không đọc được dữ liệu của chính nó. Phải đủ 3/5 mảnh Shamir mới mở (unseal) được. **Trong dự án:** các mảnh nằm trên laptop, ngoài AWS. |
| **KMS** | Key Management Service: dịch vụ quản lý khóa, ứng dụng không cầm khóa mà nhờ KMS mã hóa / giải mã. **Trong dự án:** KMS là Vault Transit (không dùng AWS KMS). |
| **Vault Transit** | Chức năng "mã hóa như một dịch vụ" của Vault: khóa không bao giờ rời Vault. |
| **Envelope encryption** | Mã hóa "phong bì": dữ liệu mã hóa bằng DEK, rồi DEK được mã hóa (wrap) bằng KEK. |
| **DEK** | Data Encryption Key: khóa mã hóa dữ liệu. **Trong dự án:** mỗi bản ghi thanh toán một DEK riêng (AES-256-GCM). |
| **KEK** | Key Encryption Key: khóa dùng để mã hóa DEK. **Trong dự án:** `payments-kek` trong Vault Transit, chỉ `payment-svc` được dùng. |
| **Wrap / unwrap / rewrap** | Wrap: mã hóa DEK bằng KEK. Unwrap: giải mã ngược lại. Rewrap: chuyển DEK sang KEK phiên bản mới mà không lộ DEK. |
| **Xoay khóa (key rotation)** | Thay khóa định kỳ bằng phiên bản mới. Dữ liệu cũ vẫn đọc được nhờ giữ các phiên bản cũ, cho tới khi rewrap xong. |
| **Crypto-shredding** | "Hủy" dữ liệu bằng cách hủy khóa. **Trong dự án:** đặt `min_decryption_version` trong Transit để các phiên bản KEK cũ không giải mã được nữa. |
| **Credential DB động** | Vault tạo tài khoản PostgreSQL tạm cho dịch vụ, tự xóa khi hết hạn. **Trong dự án:** hạn (lease) 15 phút; không còn mật khẩu DB cố định nằm trong cấu hình. |
| **Lease** | Thời hạn của một secret do Vault cấp. Thu hồi lease thì secret mất hiệu lực ngay (ví dụ: tài khoản DB bị xóa). |
| **Secretless** | Dịch vụ không chứa secret nào trong image hay cấu hình; mọi thứ lấy lúc chạy, nhờ danh tính SPIFFE (Track G). |
| **Vault JWT auth** | Dịch vụ đăng nhập Vault bằng JWT-SVID của mình, nhận về token Vault (hạn 10 phút) chỉ có quyền của đúng dịch vụ đó. |

## 8. Kiểm toán (audit)

| Thuật ngữ | Nghĩa |
|---|---|
| **Audit log** | Nhật ký kiểm toán: ghi lại ai (dịch vụ nào, thay mặt người dùng nào) đã làm gì, với chính sách nào, khóa phiên bản nào. |
| **Chuỗi băm (hash chain)** | Mỗi bản ghi chứa mã băm của bản ghi trước: `h_i = SHA-256(h_{i-1} ‖ bản ghi i)`. Sửa hay xóa một bản ghi là đứt chuỗi từ đó trở đi. |
| **Điểm neo (anchor)** | Định kỳ (mỗi 100 bản ghi hoặc 60 s), mã băm mới nhất của chuỗi được ký Ed25519 bằng khóa trong Vault. Kẻ sửa log không thể dựng lại chuỗi vì không có khóa ký. |
| **`trace_id`** | Mã gắn vào một request và mọi bước con của nó, để ghép lại toàn bộ hành trình khi điều tra. |
| **Loki, Grafana** | Loki lưu log tập trung; Grafana hiển thị dashboard. **Trong dự án:** dashboard nằm ở `platform/observability/dashboards/`. |

## 9. AWS

| Thuật ngữ | Nghĩa |
|---|---|
| **EC2** | Dịch vụ máy ảo của AWS. **Trong dự án:** 3 máy, region `ap-southeast-2`. AWS chỉ dùng như "nhà cho thuê máy", không dùng dịch vụ quản lý danh tính hay khóa của AWS. |
| **VPC** | Mạng riêng ảo trên AWS. **Trong dự án:** `10.20.0.0/16`. |
| **Security group** | Tường lửa của AWS. **Trong dự án:** chỉ mở cổng SSH 22 cho IP của người quản trị. |
| **IMDS, IMDSv2** | Instance Metadata Service: địa chỉ nội bộ để máy EC2 hỏi thông tin về chính nó, kể cả credential AWS. IMDSv2 là phiên bản an toàn hơn. **Trong dự án:** bắt buộc IMDSv2 với giới hạn hop 1, nên pod không với tới được. |
| **Instance profile / IAM role** | Cách gán quyền AWS cho máy EC2. **Trong dự án:** không gán, vì không workload nào cần gọi API AWS. |
| **Snapshot EBS** | Bản chụp ổ đĩa máy ảo. Đồ án coi đây là điểm có thể lộ, nên khóa CA SPIRE chỉ để trong RAM. |
| **Terraform** | Công cụ mô tả hạ tầng bằng code. **Trong dự án:** dựng VPC và 3 EC2, nằm ở `infra/`. |

## 10. Công cụ

| Thuật ngữ | Nghĩa |
|---|---|
| **pytest** | Framework kiểm thử Python. **Trong dự án:** chạy bộ tấn công AT-01…AT-15 trong `tests/`. |
| **k6** | Công cụ đo tải và độ trễ. **Trong dự án:** đo chi phí hiệu năng trong `bench/`. |
| **gitleaks** | Công cụ quét repo tìm secret bị lỡ commit. Kết quả của đồ án: 0 secret. |
| **make** | Công cụ chạy lệnh theo tên (ví dụ `make gd2-verify`). Mọi bước dựng và kiểm thử đều có lệnh `make` trong `Makefile`. |

## 11. Ký hiệu riêng của đồ án

| Ký hiệu | Nghĩa |
|---|---|
| **GĐ0 … GĐ8** | Các giai đoạn thực hiện. Mỗi giai đoạn có tài liệu ở `docs/GDx/README.md`. GĐ0: phân tích, thiết kế. GĐ1: hạ tầng, PKI. GĐ2: định danh. GĐ3: xác thực. GĐ4: phân quyền, ủy quyền. GĐ5: khóa, secret, audit. GĐ6: tấn công thử, đo hiệu năng. GĐ7: đánh giá, báo cáo cuối. GĐ8: demo, đóng gói. |
| **P0 (baseline)** | Phiên bản "cũ" cố ý không an toàn: API key tĩnh + tin theo IP. Dùng để so sánh trước/sau. |
| **P1** | Deployment profile của đồ án: Kubernetes + SPIFFE/SPIRE + OPA + KMS. |
| **Track A … J** | Các hướng nội dung của đề bài. Đồ án làm A, B, C, D, E, F, H (gộp G), làm rút gọn J (hậu lượng tử), không làm I (liên miền). |
| **I1 … I10** | 10 invariant: các tính chất luôn phải đúng. Ví dụ I1 "danh tính thay vì vị trí", I3 "credential ngắn hạn". Danh sách ở báo cáo GĐ7 §1.2. |
| **T-xx** | Mối đe dọa (threat) trong mô hình đe dọa. |
| **SR-xx** | Security Requirement: yêu cầu an toàn. Có 17 SR (15 bắt buộc, 2 tùy chọn), mỗi SR có tiêu chí kiểm chứng. Xem `docs/GD0/04-requirements.md`. |
| **CR-xx** | Cryptographic Requirement: yêu cầu mật mã suy ra từ SR. Xem `docs/GD0/06-crypto-req.md`. |
| **M1 … M17** | Các cơ chế mật mã đã chọn, kèm thuật toán và tham số. Xem `docs/GD0/07-crypto-design.md`. |
| **AT-01 … AT-15** | Các kịch bản tấn công tự động, chạy trên cả P0 và hệ thống mới. Kết quả ở `evidence/D7_attacks.csv`. |
| **D1 … D9** | Các file bằng chứng (CSV) trong `evidence/`: D1 các instance và danh tính, D2 vòng đời credential, D3 xác thực, D4 phân quyền, D5 ủy quyền, D6 dùng khóa, D7 tấn công, D8 hiệu năng, D9 hậu lượng tử. |
| **F0 … F14** | Các luồng dữ liệu của đặc tả, từ dựng trust domain (F0) đến điều tra sau sự cố (F14). |
| **B0 … B5** | Các bước thiết lập danh tính: đăng ký nền tảng → khởi động instance → attestation → cấp SVID → sử dụng → phân quyền. |
| **TB0 … TB7** | Các ranh giới tin cậy (trust boundary), ví dụ TB0 laptop ↔ AWS, TB4 dịch vụ ↔ dịch vụ. |
| **Ma trận truy vết** | Bảng nối mỗi đe dọa → yêu cầu → cơ chế → mã nguồn → test → bằng chứng. Ở `docs/GD7/traceability.csv`. |
| **Pod `rogue`** | Pod đóng vai kẻ tấn công đã lọt vào mạng cụm, nằm ở namespace `rogue`. |
| **Runbook** | Sổ tay vận hành: các bước xử lý sự cố, xoay credential, thêm dịch vụ mới. Ở `docs/GD8/runbook.md`. |
