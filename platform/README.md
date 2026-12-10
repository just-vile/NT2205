# platform/ — Helm values và manifest trong cụm (GĐ1–GĐ2)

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

Mật khẩu (DB, admin Keycloak, admin Grafana, API key P0) sinh ngẫu nhiên lúc deploy, chỉ nằm trong Kubernetes Secret (k3s mã hóa Secret trong datastore). `identities/` chứa `registry.yaml` (chốt GĐ0) và `ClusterSPIFFEID` (GĐ2).
