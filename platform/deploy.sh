#!/usr/bin/env bash
# make deploy — cài toàn bộ thành phần GĐ1 bằng Helm values trong repo. Chạy TRÊN cp-01
# (scripts/cluster.sh deploy đóng gói platform/ + services/ và đẩy qua SSH). Chạy lại được nhiều lần.
#
#   bash platform/deploy.sh                 # tất cả, theo thứ tự
#   bash platform/deploy.sh vault keycloak  # chỉ một số thành phần
#
# Thành phần: namespaces secrets cnpg postgres vault keycloak opa observability knative p0 spire probes
# (spire cần Vault đã unseal + pki_int + vault.sh tls/spire; khi dựng mới, rebuild gọi spire sau bước PKI)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
# shellcheck disable=SC1091
source "$HERE/versions.env"
export KUBECONFIG="${KUBECONFIG:-$HOME/.kube/config}"

log() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
gen() { openssl rand -base64 48 | tr -d '/+=\n' | cut -c1-32; }   # 32 ký tự [A-Za-z0-9], ~190 bit, CSPRNG
secret_get() { kubectl -n "$1" get secret "$2" -o "jsonpath={.data.$3}" 2>/dev/null | base64 -d; }
has_secret() { kubectl -n "$1" get secret "$2" >/dev/null 2>&1; }
# Ghi Secret qua stdin (không để mật khẩu trong argv).
put_secret() { # ns name type key=value...
  local ns=$1 name=$2 type=$3; shift 3
  { echo "apiVersion: v1"; echo "kind: Secret"; echo "type: $type"
    echo "metadata: {name: $name, namespace: $ns, labels: {nt2205.lab/generated: deploy}}"
    echo "stringData:"; for kv in "$@"; do printf '  %s: "%s"\n' "${kv%%=*}" "${kv#*=}"; done
  } | kubectl apply -f - >/dev/null
  echo "  secret $ns/$name"
}
retry() { local n=0; until "$@"; do n=$((n+1)); [[ $n -ge 30 ]] && return 1; sleep 5; done; }
helm_up() { # release chart version ns values [extra...]
  local rel=$1 chart=$2 ver=$3 ns=$4 values=$5; shift 5
  helm upgrade --install "$rel" "$chart" --version "$ver" -n "$ns" --create-namespace -f "$values" "$@"
}

repos() {
  log "Helm repo"
  helm repo add hashicorp https://helm.releases.hashicorp.com --force-update >/dev/null
  helm repo add cnpg https://cloudnative-pg.github.io/charts --force-update >/dev/null
  helm repo add codecentric https://codecentric.github.io/helm-charts --force-update >/dev/null
  helm repo add grafana https://grafana.github.io/helm-charts --force-update >/dev/null
  helm repo add prometheus-community https://prometheus-community.github.io/helm-charts --force-update >/dev/null
  helm repo add knative-operator https://knative.github.io/operator --force-update >/dev/null
  helm repo add opa https://open-policy-agent.github.io/kube-mgmt/charts --force-update >/dev/null
  helm repo add spiffe https://spiffe.github.io/helm-charts-hardened/ --force-update >/dev/null
  helm repo update >/dev/null
}

c_namespaces() { log "Namespaces + Pod Security Admission"; kubectl apply -f "$HERE/namespaces.yaml"; }

c_secrets() {
  log "Secret sinh ngẫu nhiên (chỉ tạo nếu chưa có)"
  has_secret data pg-p0 || put_secret data pg-p0 kubernetes.io/basic-auth username=p0_app "password=$(gen)"
  has_secret data pg-keycloak || put_secret data pg-keycloak kubernetes.io/basic-auth username=keycloak "password=$(gen)"
  # Keycloak (ns security) cần cùng mật khẩu DB: chép từ ns data.
  put_secret security pg-keycloak Opaque username=keycloak "password=$(secret_get data pg-keycloak password)"
  has_secret security keycloak-admin || put_secret security keycloak-admin Opaque username=admin "password=$(gen)"
  has_secret observability grafana-admin || put_secret observability grafana-admin Opaque admin-user=admin "admin-password=$(gen)"
  # Baseline P0: API key tĩnh dùng chung + connection string DB tĩnh, đưa vào biến môi trường.
  if ! has_secret p0 p0-env; then
    put_secret p0 p0-env Opaque "API_KEY=p0-$(gen)" \
      "DATABASE_URL=postgresql://p0_app:$(secret_get data pg-p0 password)@pg-rw.data.svc:5432/shop_p0?sslmode=require"
  fi
}

c_cnpg() {
  log "CloudNativePG operator ($CNPG_CHART)"
  helm_up cnpg cnpg/cloudnative-pg "$CNPG_CHART" cnpg-system "$HERE/cnpg/values.yaml" --wait --timeout 5m
}

c_postgres() {
  log "PostgreSQL (Cluster pg, ns data)"
  retry kubectl apply -f "$HERE/postgres/cluster.yaml"
  kubectl -n data wait --for=condition=Ready cluster/pg --timeout=10m
}

c_vault() {
  log "Vault ($VAULT_CHART) — sealed sau khi cài; chạy vault/vault.sh init|unseal từ laptop"
  # Listener TLS khi đã có chứng chỉ server từ pki_int (vault/vault.sh tls); lần dựng đầu chạy HTTP.
  local tls=()
  if has_secret security vault-tls; then tls=(-f "$HERE/vault/values-tls.yaml"); echo "  listener TLS (Secret vault-tls)"; fi
  helm_up vault hashicorp/vault "$VAULT_CHART" security "$HERE/vault/values.yaml" "${tls[@]}"
  # StatefulSet dùng OnDelete nên không có rollout status; pod Running nhưng chưa Ready khi còn sealed.
  retry kubectl -n security get pod vault-0 >/dev/null 2>&1
  kubectl -n security wait --for=jsonpath='{.status.phase}'=Running pod/vault-0 --timeout=5m
}

c_keycloak() {
  log "Keycloak ($KEYCLOAK_CHART)"
  helm_up keycloak codecentric/keycloakx "$KEYCLOAK_CHART" security "$HERE/keycloak/values.yaml" --wait --timeout 12m
}

c_opa() {
  log "OPA + kube-mgmt ($OPA_CHART)"
  helm_up opa opa/opa-kube-mgmt "$OPA_CHART" security "$HERE/opa/values.yaml" --wait --timeout 5m
}

c_observability() {
  log "Loki / Alloy / Prometheus / Grafana"
  helm_up loki grafana/loki "$LOKI_CHART" observability "$HERE/observability/loki-values.yaml" --wait --timeout 10m
  helm_up prometheus prometheus-community/prometheus "$PROMETHEUS_CHART" observability "$HERE/observability/prometheus-values.yaml" --wait --timeout 10m
  helm_up grafana grafana/grafana "$GRAFANA_CHART" observability "$HERE/observability/grafana-values.yaml" --wait --timeout 10m
  helm_up alloy grafana/alloy "$ALLOY_CHART" observability "$HERE/observability/alloy-values.yaml" --wait --timeout 5m
}

c_knative() {
  log "Knative Operator ($KNATIVE_OPERATOR_CHART) + Serving $KNATIVE_SERVING_VERSION + Kourier"
  helm_up knative-operator knative-operator/knative-operator "$KNATIVE_OPERATOR_CHART" knative-operator "$HERE/knative/values.yaml" --wait --timeout 5m
  retry bash -c "sed 's/\${KNATIVE_SERVING_VERSION}/$KNATIVE_SERVING_VERSION/' '$HERE/knative/serving.yaml' | kubectl apply -f -"
  kubectl -n knative-serving wait --for=condition=Ready knativeserving/knative-serving --timeout=10m
}

c_spire() {
  log "SPIRE ($SPIRE_CHART, CRDs $SPIRE_CRDS_CHART): Server + Agent + SPIFFE CSI + OIDC Discovery + controller manager"
  kubectl apply -f "$HERE/namespaces.yaml" >/dev/null   # spire-server (restricted), spire-system (privileged)
  # deploy.sh chạy trên cp-01: tạo thư mục cho PV local của datastore (uid/gid 1000 = securityContext của chart).
  sudo install -d -m 0700 -o 1000 -g 1000 /var/lib/nt2205/spire-server
  kubectl apply -f "$HERE/spire/datastore-pv.yaml" >/dev/null
  # Root CA offline (công khai) để SPIRE xác minh chứng chỉ server của Vault (UpstreamAuthority vault).
  kubectl -n spire-server create secret generic vault-ca --from-file=ca.crt="$REPO/pki/certs/root-ca.crt"     --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  helm_up spire-crds spiffe/spire-crds "$SPIRE_CRDS_CHART" spire-server "$HERE/spire/crds-values.yaml" --wait --timeout 5m
  helm_up spire spiffe/spire "$SPIRE_CHART" spire-server "$HERE/spire/values.yaml" --wait --timeout 10m
  kubectl -n spire-server rollout status statefulset/spire-server --timeout=5m
  kubectl -n spire-system rollout status daemonset/spire-agent --timeout=5m
  log "ClusterSPIFFEID (platform/identities)"
  retry kubectl apply -f "$HERE/identities/cluster-spiffe-ids.yaml"
  kubectl get clusterspiffeids -o custom-columns='NAME:.metadata.name,CLASS:.spec.className,ID:.spec.spiffeIDTemplate'
}

c_probes() {
  log "Identity probe (GĐ2): 5 service nhận SVID qua SPIFFE CSI (shop, security, edge) + payment-svc trên Knative"
  kubectl apply -f "$REPO/services/svid-probe/k8s/"
}

c_p0() {
  log "Baseline P0 (ns p0): order/payment/report-svc với API key tĩnh + tin theo IP"
  kubectl apply -f "$REPO/services/p0/k8s/"
  kubectl -n p0 rollout restart deployment >/dev/null   # nạp image mới nếu vừa import
  for d in order-svc payment-svc report-svc; do kubectl -n p0 rollout status "deployment/$d" --timeout=5m; done
}

ALL=(namespaces secrets cnpg postgres vault keycloak opa observability knative p0 spire probes)
[[ $# -eq 0 ]] && set -- "${ALL[@]}"
repos
for c in "$@"; do "c_$c"; done

log "Trạng thái"
helm list -A
kubectl get pods -A -o wide --sort-by=.spec.nodeName | awk '{printf "%-18s %-48s %-8s %-10s %s\n",$1,$2,$3,$4,$8}'
