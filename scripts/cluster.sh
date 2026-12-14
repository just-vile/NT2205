#!/usr/bin/env bash
# GĐ1 — dựng và vận hành cụm k3s từ laptop (qua SSH, cp-01 là jump host).
#
#   bash scripts/cluster.sh k3s          # cài k3s server (cp-01) + join agent (wk-01, wk-02), chờ Ready
#   bash scripts/cluster.sh k3s-reset    # gỡ k3s trên cả 3 máy (XÓA toàn bộ dữ liệu cụm, kể cả PV Vault)
#   bash scripts/cluster.sh p0-image     # build image baseline P0 (docker trên laptop), nạp vào containerd wk-01
#   bash scripts/cluster.sh deploy [c..] # đẩy platform/ + services/ lên cp-01, chạy platform/deploy.sh
#   bash scripts/cluster.sh verify       # kiểm tra cụm: node, pod, Knative hello (scale-to-zero), DB TLS
#   bash scripts/cluster.sh kubectl ...  # kubectl trên cp-01
#   bash scripts/cluster.sh forward <grafana|keycloak|vault|prometheus> [cổng laptop]   # SSH tunnel
#   bash scripts/cluster.sh rebuild      # k3s-reset → k3s → image → deploy → vault init/unseal/pki/tls/spire → SPIRE → GĐ4 vault setup/cert/OPA/Keycloak → services → smoke/verify
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SSH_CFG="$ROOT/infra/ssh_config"
CI="$ROOT/infra/cloud-init"
EVID="$ROOT/docs/GD1/evidence"
P0_IMAGE="nt2205/p0-svc:gd1"

s() { local n=$1; shift; ssh -F "$SSH_CFG" -o BatchMode=yes -o ConnectTimeout=15 -o ConnectionAttempts=3 -o ServerAliveInterval=20 "$n" "$@"; }
kc() { s cp-01 "kubectl $(printf '%q ' "$@")"; }

# Chạy một script cloud-init trên máy đang chạy: env ghim + biến riêng của node + nội dung script.
run_ci() { # node script KEY=VAL...
  local n=$1 script=$2; shift 2
  { echo "set -a"; cat "$CI/k3s.env"; for kv in "$@"; do echo "$kv"; done; echo "set +a"; cat "$CI/$script"; } \
    | s "$n" 'cat > /tmp/nt2205-ci.sh && sudo bash /tmp/nt2205-ci.sh; rc=$?; rm -f /tmp/nt2205-ci.sh; exit $rc'
}

k3s_install() {
  echo "== cp-01: k3s server"
  run_ci cp-01 k3s-server.sh NODE_IP=10.20.1.10
  # Token join chỉ đi qua bộ nhớ của laptop (SSH), không qua user_data/IMDS, không ghi ra đĩa laptop.
  local token; token="$(s cp-01 'sudo cat /var/lib/rancher/k3s/server/node-token')"
  for spec in wk-01:10.20.1.21:app wk-02:10.20.1.22:security; do
    IFS=: read -r n ip role <<<"$spec"
    echo "== $n: k3s agent (role=$role)"
    printf '%s' "$token" | s "$n" 'sudo install -d -m 0755 /etc/rancher/k3s && sudo install -m 0600 /dev/stdin /etc/rancher/k3s/agent-token'
    run_ci "$n" k3s-agent.sh "NODE_IP=$ip" "NODE_ROLE=$role"
  done
  unset token
  echo "== chờ 3 node Ready"
  for _ in $(seq 1 40); do [[ "$(kc get nodes --no-headers 2>/dev/null | grep -c ' Ready')" == 3 ]] && break; sleep 5; done
  kc wait --for=condition=Ready node --all --timeout=180s
  kc get nodes -o wide -L nt2205.lab/role
  kc get nodes -o custom-columns='NODE:.metadata.name,TAINTS:.spec.taints[*].key'
}

k3s_reset() {
  for n in wk-01 wk-02; do
    echo "== $n: gỡ k3s agent"
    s "$n" 'if [ -x /usr/local/bin/k3s-agent-uninstall.sh ]; then sudo /usr/local/bin/k3s-agent-uninstall.sh >/dev/null 2>&1; fi; sudo rm -rf /etc/rancher/k3s; echo done'
  done
  echo "== cp-01: gỡ k3s server"
  s cp-01 'if [ -x /usr/local/bin/k3s-uninstall.sh ]; then sudo /usr/local/bin/k3s-uninstall.sh >/dev/null 2>&1; fi; rm -rf ~/.kube ~/nt2205; echo done'
}

p0_image() {
  echo "== build $P0_IMAGE (docker, laptop)"
  docker build -q -t "$P0_IMAGE" "$ROOT/services/p0"
  docker image inspect "$P0_IMAGE" --format 'image id {{.Id}}'
  echo "== nạp vào containerd của wk-01 (qua SSH, không cần registry)"
  docker save "$P0_IMAGE" | gzip -1 | s wk-01 'gunzip | sudo k3s ctr -n k8s.io images import - >/dev/null && sudo k3s ctr -n k8s.io images ls -q | grep p0-svc'
}

push_repo() {
  # Chỉ những thư mục deploy cần; không đẩy infra/, pki/, docs/ (không có bí mật nào trong đó, nhưng không cần).
  (cd "$ROOT" && tar -czf - platform services policies keycloak pki/certs) \
    | s cp-01 'rm -rf ~/nt2205 && mkdir -p ~/nt2205 && tar -xzf - -C ~/nt2205'
}

deploy() { push_repo; s cp-01 "bash ~/nt2205/platform/deploy.sh $*"; }

verify() {
  mkdir -p "$EVID"
  local out; out="$EVID/cluster-verify-$(date -u +%Y%m%dT%H%M%SZ).txt"
  {
    echo "# GĐ1 cluster verify — $(date -u +%FT%TZ)"
    echo "## 1. Node, vai trò, taint"
    kc get nodes -o wide -L nt2205.lab/role
    kc get nodes -o custom-columns='NODE:.metadata.name,TAINTS:.spec.taints[*].key,EFFECT:.spec.taints[*].effect'
    echo; echo "## 2. Helm release"
    s cp-01 'helm list -A'
    echo; echo "## 3. Pod theo node (security/data/observability phải nằm trên wk-02)"
    kc get pods -A -o 'custom-columns=NS:.metadata.namespace,POD:.metadata.name,STATUS:.status.phase,NODE:.spec.nodeName' --sort-by=.spec.nodeName
    echo; echo "## 4. Pod không Running/Succeeded"
    kc get pods -A --field-selector=status.phase!=Running,status.phase!=Succeeded || true
    echo; echo "## 5. Pod Security Admission: thử tạo pod hostNetwork trong ns rogue (phải bị từ chối)"
    s cp-01 'cat <<EOF | kubectl apply --dry-run=server -f - 2>&1 | tail -2
apiVersion: v1
kind: Pod
metadata: {name: psa-probe, namespace: rogue}
spec:
  hostNetwork: true
  containers: [{name: c, image: busybox:1.37, command: ["sleep","1"]}]
EOF'
    echo; echo "## 6. Knative Serving + Kourier: ksvc hello, gọi qua Kourier, rồi chờ scale-to-zero"
    s cp-01 'kubectl apply -f ~/nt2205/platform/knative/hello.yaml >/dev/null && kubectl -n kn-smoke wait --for=condition=Ready ksvc/hello --timeout=180s && kubectl -n kn-smoke get ksvc hello'
    s cp-01 'kubectl -n kn-smoke run curl --rm -i --restart=Never --image=curlimages/curl:8.11.1 -- -s -m 20 -H "Host: hello.kn-smoke.example" http://kourier-internal.knative-serving.svc 2>/dev/null | grep -v "pod .* deleted"'
    echo "Số pod hello ngay sau request: $(s cp-01 'kubectl -n kn-smoke get pods -l serving.knative.dev/service=hello --no-headers 2>/dev/null | wc -l')"
    sleep 100
    echo "Số pod hello sau 100 s không có request (scale-to-zero): $(s cp-01 'kubectl -n kn-smoke get pods -l serving.knative.dev/service=hello --field-selector=status.phase=Running --no-headers 2>/dev/null | wc -l')"
    s cp-01 'kubectl delete ns kn-smoke --wait=false >/dev/null'
    echo; echo "## 7. PostgreSQL: chỉ nhận TLS (kết nối không TLS bị pg_hba từ chối)"
    s cp-01 'PW=$(kubectl -n data get secret pg-p0 -o jsonpath={.data.password} | base64 -d)
      for mode in require disable; do
        printf "sslmode=%-8s -> " $mode
        kubectl -n data exec pg-1 -c postgres -- env PGPASSWORD="$PW" psql "host=pg-rw.data.svc dbname=shop_p0 user=p0_app sslmode=$mode" -Atc "select version from (select ssl, version from pg_stat_ssl where pid=pg_backend_pid()) s" 2>&1 | head -1
      done'
    echo; echo "## 8. Endpoint sức khỏe"
    s cp-01 'kubectl -n security exec vault-0 -- vault status 2>&1 | grep -E "Initialized|Sealed|Version|Storage"'
    s cp-01 'kubectl -n security run curl-kc --rm -i --restart=Never --image=curlimages/curl:8.11.1 -- -s -m 10 http://keycloak-keycloakx-http.security.svc:9000/health/ready 2>/dev/null | grep -v "pod .* deleted" | tr -d "\n " | sed "s/^/keycloak \/health\/ready: /"; echo'
    s cp-01 'kubectl -n security run curl-opa --rm -i --restart=Never --image=curlimages/curl:8.11.1 -- -sk -m 10 -o /dev/null -w "%{http_code}" https://opa-opa-kube-mgmt.security.svc:8181/health 2>/dev/null | grep -o "^[0-9][0-9][0-9]" | head -1 | sed "s/^/opa \/health (HTTPS): HTTP /"; echo'
    s cp-01 'kubectl -n observability run curl-loki --rm -i --restart=Never --image=curlimages/curl:8.11.1 -- -s -m 10 http://loki.observability.svc:3100/ready 2>/dev/null | head -1 | sed "s/^/loki: /"'
    s cp-01 'kubectl -n observability run curl-loki2 --rm -i --restart=Never --image=curlimages/curl:8.11.1 -- -s -m 10 "http://loki.observability.svc:3100/loki/api/v1/label/namespace/values" 2>/dev/null | head -1 | sed "s/^/loki namespaces có log: /"'
  } 2>&1 | tee "$out"
  echo "Bằng chứng: $out"
}

forward() {
  local what=${1:?grafana|keycloak|vault|prometheus} lport=${2:-}
  local ns svc port
  case $what in
    grafana)    ns=observability svc=grafana port=80;            lport=${lport:-3000} ;;
    prometheus) ns=observability svc=prometheus-server port=80;  lport=${lport:-9090} ;;
    keycloak)   ns=security svc=keycloak-keycloakx-http port=8443;         lport=${lport:-8443} ;;  # GĐ4: chỉ HTTPS (SAN có localhost)
    vault)      ns=security svc=vault port=8200;                 lport=${lport:-8200} ;;
    *) echo "không biết $what"; exit 2 ;;
  esac
  echo "http://127.0.0.1:$lport  (Ctrl+C để đóng)"
  ssh -F "$SSH_CFG" -L "$lport:127.0.0.1:$lport" cp-01 "kubectl -n $ns port-forward svc/$svc $lport:$port"
}

case "${1:-}" in
  k3s)       k3s_install ;;
  k3s-reset) k3s_reset ;;
  p0-image)  p0_image ;;
  deploy)    shift; deploy "$@" ;;
  verify)    verify ;;
  kubectl)   shift; kc "$@" ;;
  forward)   shift; forward "$@" ;;
  rebuild)
    t0=$(date +%s)
    k3s_reset; k3s_install; p0_image; bash "$ROOT/scripts/gd2.sh" image
    # SPIRE cần Vault đã unseal + pki_int + TLS + Kubernetes auth, nên cài sau bước Vault.
    deploy namespaces secrets cnpg postgres vault opa observability knative p0
    bash "$ROOT/vault/vault.sh" init; bash "$ROOT/vault/vault.sh" unseal; bash "$ROOT/vault/vault.sh" pki
    bash "$ROOT/vault/vault.sh" tls; bash "$ROOT/vault/vault.sh" spire
    deploy spire probes
    # GĐ4: Transit sts-signing + JWT auth (cần SPIRE OIDC), chứng chỉ pki_int → OPA TLS + policy, Keycloak HTTPS + realm
    bash "$ROOT/vault/vault.sh" setup; bash "$ROOT/vault/vault.sh" tls-svc opa keycloak gateway
    deploy opa keycloak
    # GĐ3: image service (ghim digest) → ClusterSPIFFEID theo digest → service thật
    bash "$ROOT/scripts/gd3.sh" images; deploy identities services
    bash "$ROOT/services/p0/smoke.sh"; bash "$ROOT/scripts/gd2.sh" verify; bash "$ROOT/scripts/gd4.sh" verify
    echo "rebuild xong sau $(( $(date +%s) - t0 )) s"
    ;;
  *) sed -n '2,13p' "$0"; exit 2 ;;
esac
