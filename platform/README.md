# platform/ — Helm values và manifest trong cụm (GĐ1–GĐ3)

`make deploy` (= `bash scripts/cluster.sh deploy`) đóng gói `platform/`, `services/`, `policies/`, đẩy lên cp-01 qua SSH rồi chạy [deploy.sh](deploy.sh) ở đó. Chạy lại được nhiều lần; `bash scripts/cluster.sh deploy vault keycloak` chỉ cài vài thành phần.

| Thành phần | Chart (phiên bản ghim trong [versions.env](versions.env)) | Values | Node |
|---|---|---|---|
| Namespace + Pod Security Admission | — | [namespaces.yaml](namespaces.yaml) | — |
| PostgreSQL | `cnpg/cloudnative-pg` + Cluster CR | [cnpg/values.yaml](cnpg/values.yaml), [postgres/cluster.yaml](postgres/cluster.yaml) | wk-02 |
| Vault | `hashicorp/vault` | [vault/values.yaml](vault/values.yaml) | wk-02 |
| Keycloak | `codecentric/keycloakx` | [keycloak/values.yaml](keycloak/values.yaml) | wk-02 |
| OPA + kube-mgmt | `opa/opa-kube-mgmt` | [opa/values.yaml](opa/values.yaml) | wk-02 |
| Loki, Alloy, Prometheus, Grafana | `grafana/*`, `prometheus-community/prometheus` | [observability/](observability/) | wk-02 |
| Knative Serving + Kourier | `knative-operator/knative-operator` + KnativeServing CR | [knative/](knative/) | wk-01 |
| Baseline P0 | — | [../services/p0/k8s/p0.yaml](../services/p0/k8s/p0.yaml) | wk-01 |
| SPIRE Server + controller manager + OIDC Discovery (GĐ2) | `spiffe/spire` + `spiffe/spire-crds` | [spire/values.yaml](spire/values.yaml), PV datastore [spire/datastore-pv.yaml](spire/datastore-pv.yaml) | cp-01 |
| SPIRE Agent + SPIFFE CSI driver (GĐ2) | (cùng chart) | như trên | cả 3 node |
| ClusterSPIFFEID 5 service (GĐ2) | — | [identities/cluster-spiffe-ids.yaml](identities/cluster-spiffe-ids.yaml) | — |
| Identity probe 5 service (GĐ2); từ GĐ3 chỉ còn sts | — | [../services/svid-probe/k8s/probes.yaml](../services/svid-probe/k8s/probes.yaml) | wk-02 |
| order-svc, report-svc, gateway, payment-svc (Knative) — GĐ3, image ghim digest | — | [../services/k8s/gd3.yaml](../services/k8s/gd3.yaml), registry → ConfigMap `nt2205-registry` | wk-01 |

Mật khẩu (DB, admin Keycloak, admin Grafana, API key P0) sinh ngẫu nhiên lúc deploy, chỉ nằm trong Kubernetes Secret (k3s mã hóa Secret trong datastore). `identities/` chứa `registry.yaml` (chốt GĐ0; GĐ3 thêm endpoint, `logical_uri`, `proxy_endpoint`, route gateway — trustkit đọc qua ConfigMap) và `ClusterSPIFFEID` (GĐ2; GĐ3 ghim selector image payment-svc theo digest, `make images` cập nhật).

Thứ tự phụ thuộc: `spire` cần Vault đã unseal, `pki_int` đã có Intermediate, listener TLS (`make vault-tls`) và Kubernetes auth (`make vault-spire`). Vault tự chọn overlay [vault/values-tls.yaml](vault/values-tls.yaml) khi Secret `security/vault-tls` tồn tại.
