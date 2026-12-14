#!/usr/bin/env bash
# Chạy TRÊN cp-01 (scripts/gd2.sh đẩy qua stdin của ssh): các phép đo cần nhiều lệnh kubectl liên tiếp.
# Mỗi mẫu đo in một dòng JSON trên stdout (bắt đầu bằng '{'), dòng khác là log tiến trình.
#   bash -s -- latency <ns> <deploy> <N> <scenario>
#   bash -s -- coldstart <N>
#   bash -s -- pods-svid <ns> <label-selector> <scenario>     # /svid của mọi pod khớp selector + metadata pod
#   bash -s -- fetch-test <name> <ns> <sa> <label> <image> <node-role> <scenario>
set -euo pipefail
export KUBECONFIG="${KUBECONFIG:-$HOME/.kube/config}"

# Ghép dòng svid_issued (log probe) + metadata pod (kubectl) thành một bản ghi JSON.
merge() { # scenario extra-json pod-json svid-line
  python3 - "$@" <<'PY'
import json, sys
scenario, extra, podj, line = sys.argv[1], json.loads(sys.argv[2] or "{}"), json.loads(sys.argv[3]), sys.argv[4]
ev = json.loads(line) if line.startswith("{") else {"event": "missing"}
st = podj.get("status", {})
cs = next((c for c in st.get("containerStatuses", []) if c["name"] in ("app", "user-container")), {})
cond = {c["type"]: c.get("lastTransitionTime") for c in st.get("conditions", [])}
rec = {"scenario": scenario, **extra, **ev,
       "pod_created": podj["metadata"]["creationTimestamp"], "pod_scheduled": cond.get("PodScheduled"),
       "container_started": (cs.get("state", {}).get("running") or {}).get("startedAt"),
       "pod_ready": cond.get("Ready"), "image_id": cs.get("imageID"), "node": podj["spec"].get("nodeName"),
       "pod_ip": st.get("podIP"), "pod": podj["metadata"]["name"]}
print(json.dumps(rec, ensure_ascii=False))
PY
}

svid_line() { kubectl -n "$1" logs "$2" -c app 2>/dev/null | grep -m1 '"event": "svid_issued"' || echo none; }

latency() { # ns deploy N scenario — xóa pod đang chạy, chờ pod MỚI Ready (Ready ⇒ đã có SVID), ghi thời gian cấp SVID
  local ns=$1 d=$2 n=$3 sc=$4 i old new seen=" "
  ready_pods() { kubectl -n "$ns" get pod -l "app.kubernetes.io/name=$d" --no-headers                    -o custom-columns='N:.metadata.name,R:.status.conditions[?(@.type=="Ready")].status,D:.metadata.deletionTimestamp'                  | awk '$2=="True" && $3=="<none>"{print $1}'; }
  for i in $(seq 1 "$n"); do
    old=$(ready_pods | head -1); seen+="$old "
    kubectl -n "$ns" delete pod "$old" --wait=false >/dev/null
    new=""
    for _ in $(seq 1 120); do
      new=$(ready_pods | while read -r p; do [[ "$seen" == *" $p "* ]] || { echo "$p"; break; }; done)
      [[ -n "$new" ]] && break; sleep 1
    done
    [[ -n "$new" ]] || { echo "lần $i: không có pod mới Ready" >&2; continue; }
    seen+="$new "
    merge "$sc" "{\"run\": $i}" "$(kubectl -n "$ns" get pod "$new" -o json)" "$(svid_line "$ns" "$new")"
    echo "lần $i/$n: $old → $new" >&2
    # chờ pod cũ biến mất hẳn để lần sau không đo chồng
    kubectl -n "$ns" wait --for=delete "pod/$old" --timeout=60s >/dev/null 2>&1 || true
    sleep 2
  done
}

coldstart() { # N lần: chờ payment-svc về 0 pod, gọi qua Kourier, đo thời gian request đầu tiên và thời gian cấp SVID
  local n=$1 i ip pod t0 out
  ip=$(kubectl -n knative-serving get svc kourier-internal -o jsonpath='{.spec.clusterIP}')
  for i in $(seq 1 "$n"); do
    for _ in $(seq 1 240); do
      [[ "$(kubectl -n shop get pod -l serving.knative.dev/service=payment-svc --no-headers 2>/dev/null | wc -l)" == 0 ]] && break; sleep 2
    done
    t0=$(date -u +%FT%T.%3NZ)
    out=$(curl -s -m 60 -o /tmp/cold.json -w '{"http_code": %{http_code}, "request_total_s": %{time_total}}' -H 'Host: payment-svc.shop.example' "http://$ip/svid" || echo '{"http_code": 0}')
    pod=$(kubectl -n shop get pod -l serving.knative.dev/service=payment-svc -o jsonpath='{.items[0].metadata.name}')
    sleep 1
    merge knative_cold_start "$(python3 -c "import json,sys; d=json.loads(sys.argv[1]); d.update(run=$i, request_sent_at='$t0'); print(json.dumps(d))" "$out")" \
      "$(kubectl -n shop get pod "$pod" -o json)" "$(svid_line shop "$pod")"
    echo "cold start $i/$n: $pod $out" >&2
  done
}

pods_svid() { # ns selector scenario [số pod chờ] — đọc /svid (JSON công khai) của từng pod Ready, không đang xóa
  local ns=$1 sel=$2 sc=$3 want=${4:-0} p live
  live() { kubectl -n "$ns" get pod -l "$sel" --no-headers              -o custom-columns='N:.metadata.name,R:.status.conditions[?(@.type=="Ready")].status,D:.metadata.deletionTimestamp'            | awk '$2=="True" && $3=="<none>"{print $1}'; }
  for _ in $(seq 1 120); do
    [[ $want -eq 0 || ( "$(live | wc -l)" -eq $want && "$(kubectl -n "$ns" get pod -l "$sel" --no-headers | wc -l)" -eq $want ) ]] && break; sleep 2
  done
  for p in $(live); do
    local j; j=$(kubectl -n "$ns" exec "$p" -c app -- python -c 'import urllib.request;print(urllib.request.urlopen("http://127.0.0.1:8080/svid").read().decode().replace("\n",""))')
    merge "$sc" "$j" "$(kubectl -n "$ns" get pod "$p" -o json)" "$(svid_line "$ns" "$p")"
  done
}

fetch_test() { # name ns sa label image node-role scenario — pod thử lấy SVID một lần; mong đợi: không có SVID
  local name=$1 ns=$2 sa=$3 label=$4 image=$5 role=$6 sc=$7 res
  kubectl -n "$ns" delete pod "$name" --ignore-not-found --wait=true >/dev/null
  [[ "$sa" == default ]] || kubectl -n "$ns" create serviceaccount "$sa" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  cat <<EOF | kubectl apply -f - >/dev/null
apiVersion: v1
kind: Pod
metadata:
  name: $name
  namespace: $ns
  labels: {app.kubernetes.io/name: "$label", nt2205.lab/test: gd2-negative}
spec:
  serviceAccountName: $sa
  automountServiceAccountToken: false
  restartPolicy: Never
  nodeSelector: {nt2205.lab/role: $role}
  securityContext: {runAsNonRoot: true, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: app
      image: $image
      imagePullPolicy: Never
      args: ["fetch", "--timeout", "25"]
      env:
        - {name: SPIFFE_ENDPOINT_SOCKET, value: "unix:///spiffe-workload-api/spire-agent.sock"}
        - {name: POD_NAME, valueFrom: {fieldRef: {fieldPath: metadata.name}}}
        - {name: POD_NAMESPACE, valueFrom: {fieldRef: {fieldPath: metadata.namespace}}}
        - {name: NODE_NAME, valueFrom: {fieldRef: {fieldPath: spec.nodeName}}}
        - {name: SERVICE_ACCOUNT, valueFrom: {fieldRef: {fieldPath: spec.serviceAccountName}}}
      securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
      volumeMounts: [{name: spiffe-workload-api, mountPath: /spiffe-workload-api, readOnly: true}]
  volumes:
    - {name: spiffe-workload-api, csi: {driver: csi.spiffe.io, readOnly: true}}
EOF
  kubectl -n "$ns" wait --for=jsonpath='{.status.phase}'=Succeeded "pod/$name" --timeout=60s >/dev/null 2>&1 \
    || kubectl -n "$ns" wait --for=jsonpath='{.status.phase}'=Failed "pod/$name" --timeout=60s >/dev/null 2>&1 || true
  res=$(kubectl -n "$ns" logs "$name" | grep '^{' | tail -1)
  # Entry mà controller manager tạo cho pod này (nếu có): selector đầy đủ Agent phải khớp.
  local uid ent
  uid=$(kubectl -n "$ns" get pod "$name" -o jsonpath='{.metadata.uid}')
  ent=$(kubectl -n spire-server exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server entry show         -socketPath /tmp/spire-server/private/api.sock -selector "k8s:pod-uid:$uid" -output json 2>/dev/null || echo '{}')
  python3 - "$sc" "$name" "$ns" "$sa" "$label" "$image" "$res" "$(kubectl -n "$ns" get pod "$name" -o json)" "$ent" <<'PY'
import json, sys
sc, name, ns, sa, label, image, res, podj, ent = sys.argv[1:10]
es = (json.loads(ent or "{}").get("entries") or [])
entry = [{"spiffe_id": f'spiffe://{e["spiffe_id"]["trust_domain"]}{e["spiffe_id"]["path"]}',
          "selectors": [f'{x["type"]}:{x["value"]}' for x in e["selectors"]]} for e in es]
r = json.loads(res) if res.startswith("{") else {"result": "error", "raw": res[:200]}
p = json.loads(podj)
cs = (p["status"].get("containerStatuses") or [{}])[0]
r.pop("jwt_svid", None)
print(json.dumps({"scenario": sc, "pod": name, "namespace": ns, "service_account": sa, "label": label,
                  "image": image, "image_id": cs.get("imageID"), "node": p["spec"].get("nodeName"),
                  "exit_code": ((cs.get("state") or {}).get("terminated") or {}).get("exitCode"),
                  "spire_entries_for_pod": entry, **r}, ensure_ascii=False))
PY
  kubectl -n "$ns" delete pod "$name" --wait=false >/dev/null
}

cmd=$1; shift
case $cmd in
  latency) latency "$@" ;;
  coldstart) coldstart "$@" ;;
  pods-svid) pods_svid "$@" ;;
  fetch-test) fetch_test "$@" ;;
  *) echo "unknown $cmd" >&2; exit 2 ;;
esac
