#!/usr/bin/env bash
# GĐ6 — benchmark k6, chạy TRÊN cp-01 (scripts/gd6.sh bench đẩy ~/gd6bench lên rồi gọi).
#   bash ~/gd6bench/remote.sh up                     # ConfigMap mã đo + 2 pod máy chủ đo (wk-01) + pod k6 (cp-01)
#   bash ~/gd6bench/remote.sh run CFG RUN [RATE] [DUR] # một lần chạy k6 → MỘT dòng JSON (summary + bối cảnh)
#   bash ~/gd6bench/remote.sh cold N                 # cold start Knative có / không SVID, N lần mỗi biến thể
#   bash ~/gd6bench/remote.sh down                   # xóa mọi thứ đã tạo (pod, ksvc, ConfigMap, namespace bench)
#
# Bí mật dùng cho đo (SVID mint TTL ngắn, JWT-SVID actor, token Keycloak alice, key P0 ngẫu nhiên) chỉ nằm trong
# ~/gd6-state (0600) trong lúc chuyển và trong /work (emptyDir) của pod k6; không in ra, xóa ở `down`.
set -uo pipefail
export KUBECONFIG="${KUBECONFIG:-$HOME/.kube/config}"
D="$HOME/gd6bench"; S="$HOME/gd6-state"; mkdir -p "$S"; chmod 700 "$S"
TD=nt2205.lab
ORDER=spiffe://$TD/ns/shop/sa/order-svc
GATEWAY=spiffe://$TD/ns/edge/sa/gateway
STS=spiffe://$TD/ns/security/sa/sts
K6_IMAGE=docker.io/grafana/k6@sha256:3656673de3f30424e8ebcfa46acd9558d83b6a43612d0f668ffeac953950c6c7   # 1.4.2
KC_TOKEN=https://keycloak-keycloakx-http.security.svc:8443/realms/nt2205/protocol/openid-connect/token
img() { awk -v s="$1" '$1==s{print $2}' "$D/images.lock"; }
log() { echo "# $(date -u +%FT%T.%3NZ) $*" >&2; }
spire() { kubectl -n spire-server exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server "$@" \
            -socketPath /tmp/spire-server/private/api.sock; }
k6x() { kubectl -n bench exec -i k6 -- "$@"; }
put() {  # stdin → /work/<file> trong pod k6; kiểm kích thước, thử lại (exec -i ngay sau khi pod Ready có lúc mất stdin)
  local tmp; tmp=$(mktemp "$S/put.XXXXXX"); cat > "$tmp"
  local want; want=$(wc -c < "$tmp")
  for _ in 1 2 3 4 5; do
    k6x sh -c "umask 077; cat > /work/$1" < "$tmp"
    [[ $(k6x sh -c "wc -c < /work/$1" 2>/dev/null | tr -d ' ') == "$want" ]] && break
    sleep 1
  done
  rm -f "$tmp"; }

bench_pod() {  # NAME AS(order-svc|payment-svc) NS
  cat <<EOF | kubectl apply -f - >/dev/null
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: shop, labels: {app.kubernetes.io/name: $2, nt2205.lab/test: gd6-bench}}
spec:
  serviceAccountName: $2
  automountServiceAccountToken: false
  nodeSelector: {kubernetes.io/hostname: wk-01}
  securityContext: {runAsNonRoot: true, runAsUser: 10001, runAsGroup: 10001, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: app
      image: $(img "$2")
      imagePullPolicy: IfNotPresent
      command: ["python", "/bench/server.py"]
      env:
        - {name: BENCH_AS, value: $2}
        - {name: BENCH_P0_KEY, value: "$(cat "$S/p0.key")"}
        - {name: SPIFFE_ENDPOINT_SOCKET, value: "unix:///spiffe-workload-api/spire-agent.sock"}
        - {name: NT2205_REGISTRY, value: /etc/nt2205/registry.yaml}
        - {name: POD_NAME, valueFrom: {fieldRef: {fieldPath: metadata.name}}}
        - {name: POD_NAMESPACE, valueFrom: {fieldRef: {fieldPath: metadata.namespace}}}
        - {name: NODE_NAME, valueFrom: {fieldRef: {fieldPath: spec.nodeName}}}
      # không bao giờ Ready → không lọt vào Service order-svc thật; k6 gọi thẳng IP pod
      readinessProbe: {exec: {command: ["false"]}, periodSeconds: 60}
      resources: {requests: {cpu: 100m, memory: 96Mi}, limits: {memory: 256Mi}}
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      volumeMounts:
        - {name: spiffe-workload-api, mountPath: /spiffe-workload-api, readOnly: true}
        - {name: registry, mountPath: /etc/nt2205, readOnly: true}
        - {name: bench, mountPath: /bench, readOnly: true}
  volumes:
    - {name: spiffe-workload-api, csi: {driver: csi.spiffe.io, readOnly: true}}
    - {name: registry, configMap: {name: nt2205-registry}}
    - {name: bench, configMap: {name: gd6-bench}}
EOF
}

cmd_up() {
  [[ -s "$S/p0.key" ]] || { umask 077; openssl rand -hex 24 > "$S/p0.key"; }
  kubectl get ns bench >/dev/null 2>&1 || kubectl create ns bench >/dev/null
  kubectl label ns bench --overwrite pod-security.kubernetes.io/enforce=baseline pod-security.kubernetes.io/audit=restricted \
    nt2205.lab/zone=bench >/dev/null
  kubectl -n shop create configmap gd6-bench --from-file=server.py="$D/server.py" --from-file=cold.py="$D/cold.py" \
    --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  bench_pod gd6-bench-ord order-svc
  bench_pod gd6-bench-pay payment-svc
  kubectl -n bench get pod k6 >/dev/null 2>&1 || cat <<EOF | kubectl apply -f - >/dev/null
apiVersion: v1
kind: Pod
metadata: {name: k6, namespace: bench, labels: {nt2205.lab/test: gd6-bench}}
spec:
  automountServiceAccountToken: false
  nodeSelector: {kubernetes.io/hostname: cp-01}
  tolerations: [{key: CriticalAddonsOnly, operator: Exists}]
  securityContext: {runAsNonRoot: true, runAsUser: 12345, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: k6
      image: $K6_IMAGE
      imagePullPolicy: IfNotPresent
      command: ["sleep", "14400"]
      resources: {requests: {cpu: 200m, memory: 128Mi}}
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      volumeMounts: [{name: work, mountPath: /work}, {name: tmp, mountPath: /tmp}]
  volumes: [{name: work, emptyDir: {medium: Memory}}, {name: tmp, emptyDir: {}}]
EOF
  kubectl -n bench wait --for=condition=Ready pod/k6 --timeout=180s >/dev/null
  for p in gd6-bench-ord gd6-bench-pay; do
    for _ in $(seq 60); do
      # cổng đã mở (log có thể đã bị kubelet xoay vòng nếu pod chạy lâu)
      kubectl -n shop exec "$p" -c app -- python -c 'import socket;socket.create_connection(("127.0.0.1",8443),2)' \
        >/dev/null 2>&1 && break; sleep 2
    done
    log "$p: $(kubectl -n shop get pod "$p" -o jsonpath='{.status.podIP} {.spec.nodeName}') cổng 8443 mở"
  done
  put bench.js < "$D/bench.js"
  put p0.key < "$S/p0.key"
}

creds() {  # CERT_ID(gateway|order-svc) → client.pem/key; + JWT-SVID actor (order-svc, aud sts) + token Keycloak alice
  local id=$1 m="$S/mint.txt"
  ( umask 077; spire x509 mint -spiffeID "$id" -ttl 20m > "$m" 2>/dev/null )
  awk '/^X509-SVID:/{f=1;next} /^Private key:/{f=0} f' "$m" | put client.pem
  awk '/^Private key:/{f=1;next} /^Root CAs:/{f=0} f' "$m" | put client.key
  rm -f "$m"
  spire jwt mint -spiffeID "$ORDER" -audience "$STS" -ttl 5m 2>/dev/null | grep -E '^eyJ' | head -1 | put actor.jwt
  local PW; PW=$(kubectl -n security get secret keycloak-users -o jsonpath='{.data.alice}' | base64 -d)
  kc_token "$PW" | put user.jwt
  unset PW
}
kc_token() {  # PASSWORD → access token alice (ROPC client shop-cli, scope orders:create payments:create), qua stdin
  { printf '%s\n' "$1"; cat "$D/root-ca.crt"; } | kubectl -n edge exec -i gd4-user -c app -- python -W ignore -c '
import json, ssl, sys, urllib.parse, urllib.request
pw = sys.stdin.readline().rstrip("\n"); ca = sys.stdin.read()
ctx = ssl.create_default_context(cadata=ca)
form = urllib.parse.urlencode({"grant_type": "password", "client_id": "shop-cli", "username": "alice", "password": pw,
                               "scope": "openid orders:create payments:create"}).encode()
r = urllib.request.urlopen(urllib.request.Request("'"$KC_TOKEN"'", data=form), context=ctx, timeout=20)
print(json.loads(r.read())["access_token"])' 2>/dev/null
}

cmd_run() {  # CFG RUN [RATE] [DUR]
  local cfg=$1 run=$2 rate=${3:-20} dur=${4:-60s} target
  case $cfg in
    p0) target="http://$(kubectl -n shop get pod gd6-bench-ord -o jsonpath='{.status.podIP}'):8080" ;;
    mtls|mtls_new|authz) target="https://$(kubectl -n shop get pod gd6-bench-ord -o jsonpath='{.status.podIP}'):8443"; creds "$GATEWAY" ;;
    full) target="https://$(kubectl -n shop get pod gd6-bench-pay -o jsonpath='{.status.podIP}'):8443"; creds "$ORDER" ;;
    *) echo "cfg?" >&2; return 2 ;;
  esac
  k6x rm -f /work/summary.json
  local t0; t0=$(date -u +%FT%TZ)
  k6x k6 run -q --no-color --no-usage-report -e CFG="$cfg" -e TARGET="$target" -e RATE="$rate" -e DURATION="$dur" \
      /work/bench.js > "$S/k6.out" 2>&1
  local rc=$?
  k6x cat /work/summary.json 2>/dev/null | python3 -c '
import json, sys
s = json.loads(sys.stdin.read() or "{}")
s.update(run=int(sys.argv[2]), started=sys.argv[3], k6_rc=int(sys.argv[4]), target_node="wk-01", k6_node="cp-01",
         target_port=int(sys.argv[5].rsplit(":", 1)[1]), cfg=sys.argv[1])
print(json.dumps(s))' "$cfg" "$run" "$t0" "$rc" "$target"
  grep -E "level=(error|warn)" "$S/k6.out" | head -5 | sed 's/^/# k6 /' >&2
  k6x rm -f /work/user.jwt /work/actor.jwt /work/client.key /work/client.pem
}

cold_ksvc() {  # NAME WAIT_SVID(0|1)
  local csi="" vol="" sa=default label="$1"
  if [[ $2 == 1 ]]; then
    sa=payment-svc; label=payment-svc
    csi='            - {name: spiffe-workload-api, mountPath: /spiffe-workload-api, readOnly: true}'
    vol='        - {name: spiffe-workload-api, csi: {driver: csi.spiffe.io, readOnly: true}}'
  fi
  cat <<EOF | kubectl apply -f - >/dev/null
apiVersion: serving.knative.dev/v1
kind: Service
metadata:
  name: $1
  namespace: shop
  labels: {networking.knative.dev/visibility: cluster-local, nt2205.lab/test: gd6-bench}
spec:
  template:
    metadata:
      labels: {app.kubernetes.io/name: $label, nt2205.lab/test: gd6-bench}
      annotations:
        autoscaling.knative.dev/min-scale: "0"
        autoscaling.knative.dev/max-scale: "1"
        autoscaling.knative.dev/window: "6s"
        autoscaling.knative.dev/scale-to-zero-pod-retention-period: "0s"
    spec:
      serviceAccountName: $sa
      securityContext: {runAsNonRoot: true, runAsUser: 10001, runAsGroup: 10001, seccompProfile: {type: RuntimeDefault}}
      containers:
        - name: app
          image: $(img payment-svc)
          imagePullPolicy: IfNotPresent
          command: ["python", "/bench/cold.py"]
          env:
            - {name: WAIT_SVID, value: "$2"}
            - {name: SPIFFE_ENDPOINT_SOCKET, value: "unix:///spiffe-workload-api/spire-agent.sock"}
          ports: [{containerPort: 8080}]
          resources: {requests: {cpu: 20m, memory: 64Mi}, limits: {memory: 256Mi}}
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
          volumeMounts:
            - {name: bench, mountPath: /bench, readOnly: true}
$csi
      volumes:
        - {name: bench, configMap: {name: gd6-bench}}
$vol
EOF
}
pods_of() { kubectl -n shop get pod -l "serving.knative.dev/service=$1" --no-headers 2>/dev/null | wc -l; }

cmd_cold() {
  local n=${1:-8} v i KIP
  cold_ksvc gd6-cold-svid 1; cold_ksvc gd6-cold-plain 0
  for v in gd6-cold-svid gd6-cold-plain; do kubectl -n shop wait --for=condition=Ready "ksvc/$v" --timeout=180s >/dev/null 2>&1; done
  KIP=kourier-internal.knative-serving.svc.cluster.local
  for i in $(seq "$n"); do
    for v in gd6-cold-svid gd6-cold-plain; do
      for _ in $(seq 120); do [[ $(pods_of "$v") == 0 ]] && break; sleep 2; done
      [[ $(pods_of "$v") == 0 ]] || { log "$v chưa về 0 pod"; continue; }
      k6x rm -f /work/summary.json
      local t0; t0=$(date -u +%FT%T.%3NZ)
      k6x k6 run -q --no-color --no-usage-report -e CFG=cold -e TARGET="http://$KIP/healthz" \
          -e HOST="$v.shop.svc.cluster.local" /work/bench.js > "$S/k6.out" 2>&1
      local p; p=$(kubectl -n shop get pod -l "serving.knative.dev/service=$v" -o jsonpath='{.items[0].metadata.name}' 2>/dev/null)
      local body; body=$(kubectl -n shop exec "$p" -c app -- python -c 'import urllib.request;print(urllib.request.urlopen("http://127.0.0.1:8080/healthz").read().decode())' 2>/dev/null)
      local sched; sched=$(kubectl -n shop get pod "$p" -o jsonpath='{.metadata.creationTimestamp} {.status.conditions[?(@.type=="Ready")].lastTransitionTime}' 2>/dev/null)
      k6x cat /work/summary.json 2>/dev/null | python3 -c '
import json, sys
s = json.loads(sys.stdin.read() or "{}")
try: h = json.loads(sys.argv[4] or "{}")
except ValueError: h = {}
m = s.get("metrics", {}).get("e2e_ms", {})
c = (sys.argv[6] or " ").split(" ")
print(json.dumps({"cfg": "cold", "variant": "svid" if sys.argv[1].endswith("svid") else "plain", "ksvc": sys.argv[1],
                  "run": int(sys.argv[2]), "started": sys.argv[3], "pod": sys.argv[5], "first_request_ms": m.get("max"),
                  "ok": (s.get("metrics", {}).get("op_failed", {}) or {}).get("count", 0) == 0 and bool(m),
                  "svid_ms_in_pod": h.get("svid_ms"), "pod_created": c[0], "pod_ready": c[1] if len(c) > 1 else None}))
' "$v" "$i" "$t0" "$body" "$p" "$sched"
    done
  done
}

cmd_down() {
  kubectl -n shop delete pod gd6-bench-ord gd6-bench-pay --ignore-not-found --wait=false >/dev/null
  kubectl -n shop delete ksvc gd6-cold-svid gd6-cold-plain --ignore-not-found >/dev/null
  kubectl delete ns bench --ignore-not-found --wait=false >/dev/null
  kubectl -n shop delete configmap gd6-bench --ignore-not-found >/dev/null
  rm -f "$S/p0.key" "$S/mint.txt" "$S/k6.out"
}

case "${1:-}" in
  up) cmd_up ;;
  run) shift; cmd_run "$@" ;;
  cold) shift; cmd_cold "$@" ;;
  down) cmd_down ;;
  *) sed -n '2,9p' "$0"; exit 2 ;;
esac
