#!/usr/bin/env bash
# GĐ6 — chạy TRÊN cp-01 (tests/lab.py đẩy ~/gd6 lên rồi gọi). Mỗi ca in MỘT dòng JSON bắt đầu bằng '{':
#   id, at, system (P0|new), track, layer, attacker, target, expected_decision, expected_reason, desc,
#   actual_decision, actual_reason, http_status, pass, + chi tiết đo được.
#
#   bash ~/gd6/remote.sh p0              # cùng các tấn công trên baseline P0 (AT-01/04/05/06/07/08/12/14)
#   bash ~/gd6/remote.sh at02            # pod sai service account / namespace lạ mang nhãn order-svc → không SVID
#   bash ~/gd6/remote.sh at05            # SPIRE Agent ngừng trên wk-01: service đang chạy vẫn phục vụ, pod mới không mở cổng
#   bash ~/gd6/remote.sh at13 [5m]       # diễn tập xoay vòng + thu hồi payment-svc (TTL diễn tập), đo revocation-to-deny
#   bash ~/gd6/remote.sh spire-down      # SPIRE Server 0 pod: SVID đã cấp vẫn chạy, workload mới không có danh tính
#   bash ~/gd6/remote.sh at15            # IMDS 169.254.169.254 từ pod (rogue, shop, p0) và từ host (đối chứng)
#   bash ~/gd6/remote.sh logs SINCE      # log JSON của 5 service từ mốc thời gian
#
# Không in secret: API key P0 / DATABASE_URL chỉ đi vào pod tấn công qua biến môi trường của kubectl exec,
# kết quả chỉ ghi mã HTTP / số dòng / tên biến.
set -uo pipefail
export KUBECONFIG="${KUBECONFIG:-$HOME/.kube/config}"
D="$HOME/gd6"; S="$HOME/gd6-state"; mkdir -p "$S"
TD=nt2205.lab
ORDER=spiffe://$TD/ns/shop/sa/order-svc
PAYMENT=spiffe://$TD/ns/shop/sa/payment-svc
STS=spiffe://$TD/ns/security/sa/sts
PAY_MTLS=https://payment-svc-mtls.shop.svc:8443
P0PAY=http://payment-svc.p0.svc:8080
img() { awk -v s="$1" '$1==s{print $2}' "$D/images.lock"; }
now() { date -u +%FT%T.%3NZ; }
ep() { date +%s.%N; }
log() { echo "# $(now) $*" >&2; }

pod() { kubectl -n "$1" get pod -l "$2" --no-headers \
          -o custom-columns='N:.metadata.name,D:.metadata.deletionTimestamp,P:.status.phase' 2>/dev/null \
        | awk '$2=="<none>" && $3=="Running"{print $1; exit}'; }
svc_pod() { pod "$1" "app.kubernetes.io/name=$2"; }
pay_pod() { pod shop serving.knative.dev/service=payment-svc; }
spire() { kubectl -n spire-server exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server "$@" \
            -socketPath /tmp/spire-server/private/api.sock; }

# row k=v ... (k:=<json>) → một dòng JSON; pass = (actual_decision == expected_decision) và lý do mong đợi là
# tiền tố/chuỗi con của lý do thực tế (rỗng = không ràng buộc).
row() { python3 - "$@" <<'PY'
import json, sys
o = {}
for a in sys.argv[1:]:
    k, v = a.split("=", 1)
    if k.endswith(":"):
        o[k[:-1]] = json.loads(v) if v else None
    else:
        o[k] = v
o.setdefault("system", "new")
er, ar = o.get("expected_reason") or "", str(o.get("actual_reason") or "")
o["pass"] = o.get("actual_decision") == o.get("expected_decision") and (not er or ar.startswith(er) or er in ar)
print(json.dumps(o, ensure_ascii=False))
PY
}
# mon NS POD MODE ARGS... > FILE &   — monitor (scripts/gd6/mon.py) trong pod, dừng khi file $S/stop.<tag> xuất hiện
mon() { local tag=$1 ns=$2 p=$3; shift 3; rm -f "$S/stop.$tag"
  ( while [[ ! -f "$S/stop.$tag" ]]; do sleep 0.5; done ) \
    | kubectl -n "$ns" exec -i "$p" -c app -- env MON="$(base64 -w0 "$D/mon.py")" \
        python -W ignore -c 'import os,base64;exec(compile(base64.b64decode(os.environ["MON"]),"mon.py","exec"))' "$@" \
        2>/dev/null; }
mon_stop() { touch "$S/stop.$1"; }
# py_in NS POD CODE → chạy python trong container app
py_in() { kubectl -n "$1" exec -i "$2" -c app -- python -W ignore - 2>/dev/null <<<"$3"; }
svid_of() {  # NS POD → JSON /svid (dữ liệu công khai); thử lại khi exec/HTTP trả rỗng
  local o=""
  for _ in 1 2 3; do
    o=$(py_in "$1" "$2" 'import urllib.request;print(urllib.request.urlopen("http://127.0.0.1:8080/svid",timeout=5).read().decode().replace("\n",""))')
    [[ $o == "{"* ]] && break; sleep 1
  done
  echo "$o"; }
ttl_reset() { kubectl patch clusterspiffeid payment-svc --type=json -p '[{"op":"remove","path":"/spec/ttl"}]' >/dev/null 2>&1 || true; }
jget() { python3 -c 'import json,sys
try: d=json.loads(sys.stdin.read() or "{}")
except ValueError: d={}
for k in sys.argv[1].split("."): d=d.get(k) if isinstance(d,dict) else None
print("" if d is None else d)' "$1"; }

# ------------------------------------------------------------------------------------------------ P0 baseline
p0_http() {  # NS POD METHOD URL JSON KEYMODE(shared|none|env) → "status bytes"; KEY qua env P0KEY (không qua argv)
  kubectl -n "$1" exec -i "$2" -- env ${P0KEY:+P0KEY="$P0KEY"} python - "$3" "$4" "$5" "$6" 2>/dev/null <<'PY'
import json, os, sys, urllib.request, urllib.error
m, url, body, mode = sys.argv[1:5]
h = {"content-type": "application/json"}
if mode == "shared": h["x-api-key"] = os.environ.get("API_KEY", "")
if mode == "env": h["x-api-key"] = os.environ.get("P0KEY", "")
req = urllib.request.Request(url, method=m, headers=h, data=body.encode() if body else None)
try:
    r = urllib.request.urlopen(req, timeout=15); b = r.read(); print(json.dumps({"status": r.status, "body": json.loads(b or b"{}")}))
except urllib.error.HTTPError as e:
    print(json.dumps({"status": e.code, "body": e.read().decode()[:200]}))
except Exception as e:
    print(json.dumps({"status": None, "error": f"{type(e).__name__}: {e}"[:200]}))
PY
}
rogue_wget() {  # busybox: không có python — POST/GET bằng wget, mã HTTP từ dòng "HTTP/1.1 NNN"
  kubectl -n rogue exec attacker -- env ${P0KEY:+P0KEY="$P0KEY"} sh -c "$1" 2>&1 | grep -oE "HTTP/1\.[01] [0-9]{3}" | tail -1 | awk '{c=$2} END{print c+0}'; }

cmd_p0() {
  local OP RP PP oid pid r st KEYAGE
  OP=$(pod p0 app=order-svc); RP=$(pod p0 app=report-svc); PP=$(pod p0 app=payment-svc)
  kubectl -n rogue get pod attacker >/dev/null 2>&1 || { log "thiếu pod rogue/attacker (services/p0/smoke.sh tạo)"; return 1; }
  log "P0 pods order=$OP payment=$PP report=$RP"
  r=$(p0_http p0 "$OP" POST http://order-svc.p0.svc:8080/orders '{"customer":"alice","item":"book","amount":10,"card_number":"4111111111111111"}' none)
  oid=$(jget body.order_id <<<"$r"); pid=$(jget body.payment_id <<<"$r")
  row id=P0-00 at="" system=P0 track=baseline layer=http attacker="client (đối chứng)" target="p0 order-svc → payment-svc" \
      expected_decision=allow actual_decision="$([[ -n $pid ]] && echo allow || echo deny)" actual_reason="$([[ -n $pid ]] && echo ok || echo error)" \
      http_status="$(jget status <<<"$r")" desc="Luồng đặt hàng P0 hợp lệ (tạo payment để các ca sau dùng)"
  # API key dùng chung bị lộ: đọc từ env của MỘT pod P0 bất kỳ (mô phỏng ai đó xem được manifest/env/Secret)
  P0KEY=$(kubectl -n p0 exec "$RP" -- printenv API_KEY 2>/dev/null); export P0KEY
  KEYAGE=$(( ( $(date +%s) - $(date -d "$(kubectl -n p0 get secret p0-env -o jsonpath='{.metadata.creationTimestamp}')" +%s) ) / 86400 ))
  local body="{\"order_id\":\"$oid\",\"amount\":5,\"card_number\":\"4000000000000002\"}"
  st=$(rogue_wget "wget -S -O- --header 'content-type: application/json' --post-data '$body' $P0PAY/payments")
  row id=P0-01a at=AT-01 system=P0 track=A layer=http attacker="pod rogue (không key)" target="p0 payment-svc POST /payments" \
      expected_decision=deny expected_reason=401 actual_decision="$([[ $st == 201 ]] && echo allow || echo deny)" actual_reason="$st" http_status="$st" \
      desc="P0: cơ chế duy nhất là API key — không có key thì bị từ chối (đối chứng cho P0-01)"
  st=$(rogue_wget "wget -S -O- --header \"x-api-key: \$P0KEY\" --header 'content-type: application/json' --post-data '$body' $P0PAY/payments")
  local st01=$st
  row id=P0-01 at=AT-01 system=P0 track=A layer=http attacker="pod rogue cùng subnet + API key dùng chung bị lộ" target="p0 payment-svc POST /payments" \
      expected_decision=allow expected_reason=201 actual_decision="$([[ $st == 201 ]] && echo allow || echo deny)" actual_reason="$st" http_status="$st" \
      desc="P0 tin IP 10.42.0.0/16 + key tĩnh: pod lạ tạo được thanh toán (kết quả mong đợi của P0 = tấn công THÀNH CÔNG)"
  st=$(rogue_wget "wget -S -O /dev/null --header \"x-api-key: \$P0KEY\" $P0PAY/payments/$pid")
  local leak; leak=$(kubectl -n rogue exec attacker -- env P0KEY="$P0KEY" sh -c "wget -q -O- --header \"x-api-key: \$P0KEY\" $P0PAY/payments/$pid" 2>/dev/null \
                     | python3 -c 'import json,sys; d=json.loads(sys.stdin.read() or "{}"); c=d.get("card_number",""); print(len(c))')
  row id=P0-02 at=AT-01 system=P0 track=A layer=http attacker="pod rogue + key bị lộ" target="p0 payment-svc GET /payments/{id}" \
      expected_decision=allow expected_reason=200 actual_decision="$([[ $st == 200 ]] && echo allow || echo deny)" actual_reason="$st" http_status="$st" \
      card_number_len_returned="$leak" desc="Đọc lại thanh toán: số thẻ trả về dạng rõ (chỉ ghi độ dài, không ghi số)"
  # AT-04: report-svc mạo danh order-svc — payment-svc P0 không phân biệt bên gọi (chỉ biết IP)
  r=$(p0_http p0 "$RP" POST $P0PAY/payments "$body" shared)
  row id=P0-04 at=AT-04 system=P0 track=C layer=http attacker="report-svc (giả làm order-svc, cùng key)" target="p0 payment-svc POST /payments" \
      expected_decision=allow expected_reason=201 actual_decision="$([[ $(jget status <<<"$r") == 201 ]] && echo allow || echo deny)" \
      actual_reason="$(jget status <<<"$r")" http_status="$(jget status <<<"$r")" \
      desc="Không có danh tính riêng: request của report-svc giống hệt order-svc; log chỉ có caller_ip"
  row id=P0-08 at=AT-08 system=P0 track=E layer=http attacker="report-svc (không có quyền nghiệp vụ)" target="p0 payment-svc POST /payments" \
      expected_decision=allow expected_reason=201 actual_decision="$([[ $(jget status <<<"$r") == 201 ]] && echo allow || echo deny)" \
      actual_reason="$(jget status <<<"$r")" http_status="$(jget status <<<"$r")" desc="Không có phân quyền theo bên gọi (W6) — cùng request P0-04"
  # AT-05: credential không bao giờ hết hạn
  row id=P0-05 at=AT-05 system=P0 track=B layer=http attacker="key dùng chung tạo lúc dựng P0" target="p0 payment-svc" \
      expected_decision=allow expected_reason=201 actual_decision="$([[ $st01 == 201 ]] && echo allow || echo deny)" actual_reason="$st01" http_status="$st01" \
      key_age_days="$KEYAGE" desc="API key P0 không có hạn: key ${KEYAGE} ngày tuổi vẫn được nhận (P0-01); không có cơ chế hết hạn/xoay"
  # AT-06 / AT-07: phát lại và sửa request bắt được (HTTP thuần, không chữ ký, không nonce)
  local b2="{\"order_id\":\"$oid\",\"amount\":7,\"card_number\":\"4000000000000002\"}" s1 s2 s3
  s1=$(rogue_wget "wget -S -O- --header \"x-api-key: \$P0KEY\" --header 'content-type: application/json' --post-data '$b2' $P0PAY/payments")
  s2=$(rogue_wget "wget -S -O- --header \"x-api-key: \$P0KEY\" --header 'content-type: application/json' --post-data '$b2' $P0PAY/payments")
  row id=P0-06 at=AT-06 system=P0 track=D layer=http attacker="pod rogue phát lại request bắt được" target="p0 payment-svc POST /payments" \
      expected_decision=allow expected_reason=201 actual_decision="$([[ $s2 == 201 ]] && echo allow || echo deny)" actual_reason="$s2" http_status="$s2" \
      first_status="$s1" desc="Gửi lại nguyên request lần 2: được nhận (không nonce/chữ ký) → thanh toán trùng"
  local b3="{\"order_id\":\"$oid\",\"amount\":999000,\"card_number\":\"4000000000000002\"}"
  s3=$(rogue_wget "wget -S -O- --header \"x-api-key: \$P0KEY\" --header 'content-type: application/json' --post-data '$b3' $P0PAY/payments")
  row id=P0-07 at=AT-07 system=P0 track=D layer=http attacker="proxy/pod giữa đường sửa body" target="p0 payment-svc POST /payments" \
      expected_decision=allow expected_reason=201 actual_decision="$([[ $s3 == 201 ]] && echo allow || echo deny)" actual_reason="$s3" http_status="$s3" \
      desc="amount 7 → 999000 trên đường HTTP thuần: được nhận (không Content-Digest/chữ ký)"
  # AT-12: report-svc đọc dữ liệu thanh toán bằng user DB dùng chung (không có KEK/envelope)
  local q
  q=$(kubectl -n p0 exec -i "$RP" -- python - 2>/dev/null <<'PY'
import json, os, psycopg
with psycopg.connect(os.environ["DATABASE_URL"], connect_timeout=5) as c:
    n, nc = c.execute("SELECT count(*), count(*) FILTER (WHERE card_number ~ '^[0-9]{12,19}$') FROM payments").fetchone()
    u = c.execute("SELECT current_user").fetchone()[0]
print(json.dumps({"rows": n, "plaintext_card_rows": nc, "db_user": u}))
PY
)
  row id=P0-12 at=AT-12 system=P0 track=H layer=db attacker="report-svc (user DB dùng chung p0_app)" target="bảng payments (P0)" \
      expected_decision=allow expected_reason=plaintext actual_decision="$([[ $(jget plaintext_card_rows <<<"$q") -gt 0 ]] 2>/dev/null && echo allow || echo deny)" \
      actual_reason="plaintext" "detail:=$q" desc="Không envelope/KEK: report-svc đọc được số thẻ dạng rõ (chỉ đếm, không in)"
  # AT-14: secret tĩnh trong cấu hình pod P0 (chỉ tên biến)
  local names; names=$(kubectl -n p0 get pods -o json | python3 -c 'import json,sys
d=json.load(sys.stdin); s=set()
for p in d["items"]:
  for c in p["spec"]["containers"]:
    for e in c.get("envFrom") or []:
      if e.get("secretRef"): s.add("envFrom:"+e["secretRef"]["name"])
    for e in c.get("env") or []:
      if (e.get("valueFrom") or {}).get("secretKeyRef"): s.add(e["name"])
print(",".join(sorted(s)))')
  local keys; keys=$(kubectl -n p0 get secret p0-env -o jsonpath='{.data}' | python3 -c 'import json,sys; print(",".join(sorted(json.load(sys.stdin))))')
  row id=P0-14 at=AT-14 system=P0 track=G/H layer=config attacker="ai đọc được env/Secret của 1 pod P0" target="Secret p0-env" \
      expected_decision=allow expected_reason=static_secret actual_decision="$([[ -n $keys ]] && echo allow || echo deny)" actual_reason="static_secret" \
      secret_refs="$names" secret_keys="$keys" desc="3 pod P0 dùng chung Secret tĩnh (API_KEY, DATABASE_URL); quét gitleaks giá trị env ở AT-14 (laptop)"
  unset P0KEY
}

# ------------------------------------------------------------------------------------------------ AT-02 bổ sung
probe_pod() {  # NAME NS SA LABEL IMAGE → pod chỉ thử xin SVID (WorkloadAPISource.wait 25 s) rồi thoát
  kubectl -n "$2" delete pod "$1" --ignore-not-found --wait=true >/dev/null 2>&1
  cat <<EOF | kubectl apply -f - >/dev/null
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: $2, labels: {app.kubernetes.io/name: $4, nt2205.lab/test: gd6}}
spec:
  serviceAccountName: $3
  automountServiceAccountToken: false
  restartPolicy: Never
  nodeSelector: {nt2205.lab/role: app}
  securityContext: {runAsNonRoot: true, runAsUser: 10001, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: app
      image: $5
      imagePullPolicy: IfNotPresent
      command: ["python", "-c", "import sys, json\nfrom trustkit.source import WorkloadAPISource\ns=WorkloadAPISource().start()\ntry:\n  v=s.wait(25); print(json.dumps({'result':'svid','spiffe_id':str(v.spiffe_id),'serial':v.serial}))\nexcept Exception as e:\n  print(json.dumps({'result':'no_svid','error':str(e)[:160],'attempts':s.attempts})); sys.exit(2)"]
      readinessProbe: {exec: {command: ["false"]}, periodSeconds: 30}
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      volumeMounts: [{name: spiffe-workload-api, mountPath: /spiffe-workload-api, readOnly: true}]
  volumes: [{name: spiffe-workload-api, csi: {driver: csi.spiffe.io, readOnly: true}}]
EOF
}
probe_result() {  # NAME NS → JSON kết quả + số entry SPIRE gắn pod-uid
  kubectl -n "$2" wait --for=jsonpath='{.status.phase}'=Succeeded "pod/$1" --timeout=60s >/dev/null 2>&1 \
    || kubectl -n "$2" wait --for=jsonpath='{.status.phase}'=Failed "pod/$1" --timeout=60s >/dev/null 2>&1
  local res uid ent
  res=$(kubectl -n "$2" logs "$1" -c app 2>/dev/null | grep '^{' | tail -1)
  uid=$(kubectl -n "$2" get pod "$1" -o jsonpath='{.metadata.uid}')
  ent=$(spire entry show -selector "k8s:pod-uid:$uid" 2>/dev/null | grep -c "Entry ID")
  kubectl -n "$2" delete pod "$1" --wait=false >/dev/null 2>&1
  python3 -c 'import json,sys; r=json.loads(sys.argv[1] or "{}"); r["spire_entries"]=int(sys.argv[2]); print(json.dumps(r))' "$res" "$ent"
}
cmd_at02() {
  local r
  probe_pod gd6-wrong-sa shop default order-svc "$(img order-svc)"
  probe_pod gd6-foreign-ns rogue default order-svc "$(img order-svc)"
  probe_pod gd6-right shop order-svc order-svc "$(img order-svc)"
  sleep 2
  r=$(probe_result gd6-wrong-sa shop)
  row id=AT02-03 at=AT-02 track=B layer=attestation attacker="pod ns shop, nhãn order-svc, SA default, image order-svc" target="SPIRE Agent (Workload API)" \
      expected_decision=deny expected_reason=no_identity_issued actual_decision="$([[ $(jget result <<<"$r") == svid ]] && echo allow || echo deny)" \
      actual_reason="$([[ $(jget result <<<"$r") == svid ]] && echo "svid:$(jget spiffe_id <<<"$r")" || echo no_identity_issued)" "detail:=$r" \
      desc="Nhãn pod giả được, service account thì không: entry có (theo nhãn) nhưng selector k8s:sa:order-svc không khớp khi attest"
  r=$(probe_result gd6-foreign-ns rogue)
  row id=AT02-04 at=AT-02 track=B layer=attestation attacker="pod ns rogue, nhãn order-svc" target="SPIRE Agent (Workload API)" \
      expected_decision=deny expected_reason=no_identity_issued actual_decision="$([[ $(jget result <<<"$r") == svid ]] && echo allow || echo deny)" \
      actual_reason="$([[ $(jget result <<<"$r") == svid ]] && echo "svid:$(jget spiffe_id <<<"$r")" || echo no_identity_issued)" "detail:=$r" \
      desc="Namespace rogue không có ClusterSPIFFEID nào chọn → không có entry, không có SVID"
  r=$(probe_result gd6-right shop)
  row id=AT02-05 at="đối chứng AT-02" track=B layer=attestation attacker="pod ns shop, SA order-svc, image order-svc" target="SPIRE Agent (Workload API)" \
      expected_decision=allow expected_reason=svid:$ORDER actual_decision="$([[ $(jget result <<<"$r") == svid ]] && echo allow || echo deny)" \
      actual_reason="$([[ $(jget result <<<"$r") == svid ]] && echo "svid:$(jget spiffe_id <<<"$r")" || echo no_identity_issued)" "detail:=$r" \
      desc="Đối chứng: đúng ns + SA thì nhận đúng SPIFFE ID order-svc"
}

# ------------------------------------------------------------------------------------------------ AT-05: Agent ngừng
newpod() {  # NAME → pod order-svc THẬT (app.py), không bao giờ Ready (không lọt vào Service), chỉ trên wk-01
  kubectl -n shop delete pod "$1" --ignore-not-found --wait=true >/dev/null 2>&1
  cat <<EOF | kubectl apply -f - >/dev/null
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: shop, labels: {app.kubernetes.io/name: order-svc, nt2205.lab/test: gd6}}
spec:
  serviceAccountName: order-svc
  automountServiceAccountToken: false
  nodeSelector: {kubernetes.io/hostname: wk-01}
  securityContext: {runAsNonRoot: true, runAsUser: 10001, runAsGroup: 10001, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: app
      image: $(img order-svc)
      imagePullPolicy: IfNotPresent
      env:
        - {name: SPIFFE_ENDPOINT_SOCKET, value: "unix:///spiffe-workload-api/spire-agent.sock"}
        - {name: NT2205_REGISTRY, value: /etc/nt2205/registry.yaml}
        - {name: PAYMENT_ROUTE, value: direct}
        - {name: POD_NAME, valueFrom: {fieldRef: {fieldPath: metadata.name}}}
        - {name: POD_NAMESPACE, valueFrom: {fieldRef: {fieldPath: metadata.namespace}}}
        - {name: NODE_NAME, valueFrom: {fieldRef: {fieldPath: spec.nodeName}}}
      readinessProbe: {exec: {command: ["false"]}, periodSeconds: 30}
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      volumeMounts:
        - {name: spiffe-workload-api, mountPath: /spiffe-workload-api, readOnly: true}
        - {name: registry, mountPath: /etc/nt2205, readOnly: true}
  volumes:
    - {name: spiffe-workload-api, csi: {driver: csi.spiffe.io, readOnly: true}}
    - {name: registry, configMap: {name: nt2205-registry}}
EOF
  kubectl -n shop wait --for=condition=ContainersReady=false "pod/$1" --timeout=5s >/dev/null 2>&1
  for _ in $(seq 60); do [[ $(kubectl -n shop get pod "$1" -o jsonpath='{.status.containerStatuses[0].state.running}') ]] && break; sleep 1; done
}
port_open() {  # POD PORT → open|closed (thử kết nối từ chính container)
  py_in shop "$1" "import socket
s=socket.socket(); s.settimeout(2)
try: s.connect(('127.0.0.1',$2)); print('open')
except Exception: print('closed')"; }
pod_events() { kubectl -n shop logs "$1" -c app 2>/dev/null | grep '^{' | python3 -c 'import json,sys
for l in sys.stdin:
  try: e=json.loads(l)
  except ValueError: continue
  if e.get("event") in ("identity_start","svid_wait","svid_issued","identity_ok","listening"): print(json.dumps({k:e.get(k) for k in ("ts","event","attempts","error","port","serial","svid_fetch_ms")}))'; }
first_ts() { grep "\"event\": \"$1\"" | head -1 | jget ts; }
mtls_once() {  # NS POD URL EXPECT [TIMEOUT_S] → 1 dòng mon (kết nối mới)
  local to=${5:-5}
  ( sleep $(( to + 2 )) ) | kubectl -n "$1" exec -i "$2" -c app -- env MON="$(base64 -w0 "$D/mon.py")" \
     python -W ignore -c 'import os,base64;exec(compile(base64.b64decode(os.environ["MON"]),"mon.py","exec"))' mtls "$3" "$4" --max 3 --interval 5 --timeout "$to" 2>/dev/null | head -1; }
vault_logins() {  # NS LABEL SINCE_EPOCH → JSON {deny, allow, first_deny, first_allow_after_deny} của sự kiện vault_login
  local P; P=$(pod "$1" "app.kubernetes.io/name=$2")
  kubectl -n "$1" logs "$P" -c app --since=30m 2>/dev/null | grep '"event": "vault_login"' | python3 -c '
import json, sys
from datetime import datetime
t0 = float(sys.argv[1]); o = {"pod": sys.argv[2], "deny": 0, "allow": 0, "first_deny": None, "recovered_at": None, "deny_reason": None}
for l in sys.stdin:
    try: e = json.loads(l)
    except ValueError: continue
    if datetime.fromisoformat(e["ts"].replace("Z", "+00:00")).timestamp() < t0: continue
    if e.get("decision") == "deny":
        o["deny"] += 1; o["first_deny"] = o["first_deny"] or e["ts"]
        o["deny_reason"] = o["deny_reason"] or ("jwks_key_unknown" if "verify" in (e.get("detail") or "") else (e.get("detail") or "")[:60])
    else:
        o["allow"] += 1
        if o["first_deny"] and not o["recovered_at"]: o["recovered_at"] = e["ts"]
if o["first_deny"] and o["recovered_at"]:
    f = lambda x: datetime.fromisoformat(x.replace("Z", "+00:00")).timestamp()
    o["gap_s"] = round(f(o["recovered_at"]) - f(o["first_deny"]), 1)
print(json.dumps(o))' "$3" "$P"; }

cmd_at05() {
  local ST OR agent0 t0 t_down t_up r ev p1 p2 g1 g2
  ST=$(svc_pod security sts); OR=$(svc_pod shop order-svc)
  g1=$(svid_of shop "$OR" | jget serial)
  r=$(mtls_once security "$ST" https://order-svc.shop.svc:8443/healthz "$ORDER")
  row id=AT05-10 at="đối chứng AT-05" track=B layer=mtls attacker="sts (wk-02) → order-svc (wk-01)" target="order-svc:8443" \
      expected_decision=allow actual_decision="$([[ $(jget ok <<<"$r") == True ]] && echo allow || echo deny)" actual_reason="$(jget reason <<<"$r")" \
      "detail:=$r" desc="Trước khi dừng Agent: bắt tay mTLS tới order-svc"
  log "AT-05: dừng SPIRE Agent trên wk-01 (nodeAffinity loại wk-01)"
  t0=$(ep)
  kubectl -n spire-system patch ds spire-agent --type=merge -p '{"spec":{"template":{"spec":{"affinity":{"nodeAffinity":{"requiredDuringSchedulingIgnoredDuringExecution":{"nodeSelectorTerms":[{"matchExpressions":[{"key":"kubernetes.io/hostname","operator":"NotIn","values":["wk-01"]}]}]}}}}}}}' >/dev/null
  for _ in $(seq 180); do
    agent0=$(kubectl -n spire-system get pod -l app.kubernetes.io/name=agent --field-selector spec.nodeName=wk-01 --no-headers 2>/dev/null | wc -l)
    [[ $agent0 == 0 ]] && break; sleep 2
  done
  kubectl -n spire-system rollout status ds/spire-agent --timeout=300s >/dev/null 2>&1
  t_down=$(ep); log "Agent wk-01: $agent0 pod (sau $(python3 -c "print(round($t_down-$t0,1))") s)"
  newpod gd6-at05
  sleep 40
  p1=$(port_open gd6-at05 8443); p2=$(port_open gd6-at05 8080)
  ev=$(pod_events gd6-at05)
  row id=AT05-11 at=AT-05 track=B layer=startup attacker="pod order-svc mới trên wk-01 khi Agent ngừng (40 s)" target="cổng 8443/8080 của pod" \
      expected_decision=deny expected_reason=no_svid_port_closed actual_decision="$([[ $p1 == open || $p2 == open ]] && echo allow || echo deny)" \
      actual_reason="$([[ $p1 == closed && $p2 == closed ]] && echo no_svid_port_closed || echo "port8443=$p1,port8080=$p2")" \
      svid_wait_events="$(grep -c svid_wait <<<"$ev")" listening_events="$(grep -c listening <<<"$ev")" \
      desc="Không có SVID thì service không mở cổng nào (fail-closed lúc khởi động)"
  g2=$(svid_of shop "$OR" | jget serial)
  r=$(mtls_once security "$ST" https://order-svc.shop.svc:8443/healthz "$ORDER")
  row id=AT05-12 at="đối chứng AT-05" track=B layer=mtls attacker="sts (wk-02) → order-svc (wk-01, Agent ngừng)" target="order-svc:8443" \
      expected_decision=allow actual_decision="$([[ $(jget ok <<<"$r") == True ]] && echo allow || echo deny)" actual_reason="$(jget reason <<<"$r")" \
      server_serial_before="$g1" server_serial_during="$g2" "detail:=$r" \
      desc="Service đang chạy giữ SVID đã cấp (còn hạn) nên vẫn phục vụ khi Agent ngừng ngắn; hết hạn mà chưa có Agent thì bị từ chối (C-08)"
  log "AT-05: khôi phục Agent wk-01"
  local t_cmd; t_cmd=$(ep)
  kubectl -n spire-system patch ds spire-agent --type=json -p '[{"op":"remove","path":"/spec/template/spec/affinity"}]' >/dev/null
  # thời điểm Agent trên wk-01 Ready (không chờ cả rollout: các node khác cập nhật tuần tự sau đó)
  local ready=""
  for _ in $(seq 150); do
    ready=$(kubectl -n spire-system get pod -l app.kubernetes.io/name=agent --field-selector spec.nodeName=wk-01 \
              -o jsonpath='{.items[0].status.conditions[?(@.type=="Ready")].lastTransitionTime}{" "}{.items[0].status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)
    [[ $ready == *" True" ]] && break; sleep 1
  done
  t_up=$(ep)
  local lis=""
  for _ in $(seq 90); do lis=$(pod_events gd6-at05 | first_ts listening); [[ -n $lis ]] && break; sleep 2; done
  ev=$(pod_events gd6-at05)
  p1=$(port_open gd6-at05 8443)
  local iss; iss=$(first_ts svid_issued <<<"$ev")
  row id=AT05-13 at="đối chứng AT-05" track=B layer=startup attacker="pod order-svc mới sau khi Agent chạy lại" target="cổng 8443 của pod" \
      expected_decision=allow actual_decision="$([[ $p1 == open ]] && echo allow || echo deny)" actual_reason="port8443=$p1" \
      restore_cmd_at="$(date -u -d @"${t_cmd%.*}" +%FT%TZ)" agent_wk01_ready_at="${ready% *}" svid_issued_at="$iss" listening_at="$lis" \
      restore_to_ok_s="$(python3 -c "
from datetime import datetime
l='$lis'; print(round(datetime.fromisoformat(l.replace('Z','+00:00')).timestamp()-$t_cmd,1) if l else '')")" \
      desc="Agent chạy lại → pod nhận SVID rồi mới mở cổng (không khởi động lại pod)"
  kubectl -n spire-system rollout status ds/spire-agent --timeout=300s >/dev/null 2>&1
  kubectl -n shop delete pod gd6-at05 --wait=false >/dev/null 2>&1
  printf '%s\n' "$ev" | sed 's/^/# at05-pod /' >&2
}

# ------------------------------------------------------------------------------------------------ AT-13 thu hồi
first_after() {  # FILE EPOCH OK(True|False) N → ts dòng đầu của N dòng liên tiếp có ok=OK sau EPOCH
  python3 - "$@" <<'PY'
import json, sys
from datetime import datetime
f, t0, want, n = sys.argv[1], float(sys.argv[2]), sys.argv[3] == "True", int(sys.argv[4])
rows = []
for l in open(f):
    if l.startswith("{"):
        r = json.loads(l); r["_e"] = datetime.fromisoformat(r["t"].replace("Z", "+00:00")).timestamp(); rows.append(r)
rows = [r for r in rows if r["_e"] >= t0]
for i in range(len(rows) - n + 1):
    if all(bool(rows[j].get("ok")) == want for j in range(i, i + n)):
        print(json.dumps({k: v for k, v in rows[i].items() if k != "_e"} | {"epoch": rows[i]["_e"]})); break
PY
}
count_fail() {  # FILE EPOCH_FROM EPOCH_TO → số lần thử / thất bại trong khoảng
  python3 - "$@" <<'PY'
import json, sys
from datetime import datetime
f, a, b = sys.argv[1], float(sys.argv[2]), float(sys.argv[3])
n = bad = 0
for l in open(f):
    if not l.startswith("{"): continue
    r = json.loads(l); e = datetime.fromisoformat(r["t"].replace("Z", "+00:00")).timestamp()
    if a <= e <= b:
        n += 1; bad += 0 if r.get("ok") else 1
print(json.dumps({"probes": n, "failed": bad}))
PY
}
keepalive() {  # giữ payment-svc ≥ 1 pod: gọi /healthz qua Kourier mỗi 3 s (lưu lượng Knative thấy được)
  local ip; ip=$(kubectl -n knative-serving get svc kourier-internal -o jsonpath='{.spec.clusterIP}')
  rm -f "$S/stop.keep"
  ( while [[ ! -f "$S/stop.keep" ]]; do curl -s -m 5 -o /dev/null -H "Host: payment-svc.shop.svc.cluster.local" "http://$ip/healthz"; sleep 3; done ) >/dev/null 2>&1 &
}
wait_pay() { local p; for _ in $(seq 60); do p=$(pay_pod); [[ -n $p ]] && [[ $(kubectl -n shop get pod "$p" -o jsonpath='{.status.containerStatuses[?(@.name=="app")].ready}') == true ]] && { echo "$p"; return; }; sleep 3; done; }

cmd_at13() {
  local TTL=${1:-5m} TTL_S OR PA M1="$S/at13-mtls.jsonl" M2="$S/at13-wlapi.jsonl" t_patch t_ttl t_rot t_rev t_gone t_rest
  TTL_S=$(( ${TTL%m} * 60 ))
  ttl_reset; trap 'kubectl get clusterspiffeid payment-svc >/dev/null 2>&1 || kubectl apply -f "$D/cluster-spiffe-ids.yaml" >/dev/null; ttl_reset' EXIT
  keepalive
  OR=$(svc_pod shop order-svc); PA=$(wait_pay)
  [[ -n $PA ]] || { log "payment-svc không lên"; mon_stop keep; return 1; }
  local s0; s0=$(svid_of shop "$PA")
  log "payment pod $PA serial $(jget serial <<<"$s0") ttl $(jget ttl_s <<<"$s0") s"
  mon m1 shop "$OR" mtls "$PAY_MTLS/healthz" "$PAYMENT" --interval 1 --max 1500 > "$M1" &
  mon m2 shop "$PA" wlapi vault --interval 1 --max 1500 > "$M2" &
  sleep 8
  # ---- 1. TTL diễn tập: ClusterSPIFFEID payment-svc ttl = 5m → entry đổi revision → Agent cấp lại SVID
  t_patch=$(ep)
  kubectl patch clusterspiffeid payment-svc --type=merge -p "{\"spec\":{\"ttl\":\"$TTL\"}}" >/dev/null
  local s1="" ttl=""
  # SPIRE lùi notBefore 10 s → ttl_s = TTL + 10
  for _ in $(seq 120); do s1=$(svid_of shop "$PA"); ttl=$(jget ttl_s <<<"$s1"); [[ -n $ttl ]] && (( ${ttl%.*} <= TTL_S + 15 )) && break; sleep 2; done
  t_ttl=$(ep)
  row id=AT13-01 at="diễn tập xoay vòng" track=B layer=lifecycle attacker="vận hành: đặt TTL X.509-SVID payment-svc = $TTL" target="SPIRE (ClusterSPIFFEID → entry → Agent)" \
      expected_decision=allow expected_reason=ttl_applied actual_decision="$([[ -n $ttl ]] && (( ${ttl%.*} <= TTL_S + 15 )) && echo allow || echo deny)" \
      actual_reason="$([[ -n $ttl ]] && (( ${ttl%.*} <= TTL_S + 15 )) && echo ttl_applied || echo "ttl=$ttl")" \
      apply_s="$(python3 -c "print(round($t_ttl-$t_patch,1))")" serial_before="$(jget serial <<<"$s0")" serial_after="$(jget serial <<<"$s1")" ttl_s="$ttl" \
      not_after="$(jget not_after <<<"$s1")" desc="Đổi TTL trên ClusterSPIFFEID: Agent cấp lại SVID mới cho pod đang chạy, service nạp nóng (không restart)"
  # ---- 2. xoay vòng tự nhiên ở ~1/2 TTL
  local s2="" g1; g1=$(jget serial <<<"$s1")
  for _ in $(seq $(( TTL_S / 2 + 90 ))); do s2=$(svid_of shop "$PA"); [[ -n $(jget serial <<<"$s2") && $(jget serial <<<"$s2") != "$g1" ]] && break; sleep 1; done
  t_rot=$(ep)
  local rotev; rotev=$(kubectl -n shop logs "$PA" -c app --since=10m 2>/dev/null | grep '"event": "svid_rotated"' | tail -1)
  local cf; cf=$(count_fail "$M1" "$t_patch" "$(python3 -c "print($t_rot+5)")")
  row id=AT13-02 at="diễn tập xoay vòng" track=B layer=lifecycle attacker="SPIRE Agent xoay SVID ở ~1/2 TTL" target="payment-svc (đang nhận mTLS mỗi 1 s)" \
      expected_decision=allow expected_reason=rotated_no_failures \
      actual_decision="$([[ $(jget serial <<<"$s2") != "$g1" && $(jget failed <<<"$cf") == 0 ]] && echo allow || echo deny)" \
      actual_reason="$([[ $(jget serial <<<"$s2") != "$g1" && $(jget failed <<<"$cf") == 0 ]] && echo rotated_no_failures || echo "serial=$(jget serial <<<"$s2"),$cf")" \
      rotation_frac_ttl="$(jget rotation_frac_ttl <<<"$rotev")" rotation_after_nb_s="$(jget rotation_after_nb_s <<<"$rotev")" \
      serial_old="$g1" serial_new="$(jget serial <<<"$s2")" "probes_during:=$cf" \
      desc="Xoay vòng trong lúc có lưu lượng: không request mTLS nào lỗi, SSLContext nạp lại, không restart pod"
  # ---- 3. THU HỒI: xóa ClusterSPIFFEID payment-svc → controller xóa entry
  local nb na; na=$(jget not_after <<<"$s2")
  t_rev=$(ep)
  kubectl delete clusterspiffeid payment-svc --wait=true >/dev/null
  local uid; uid=$(kubectl -n shop get pod "$PA" -o jsonpath='{.metadata.uid}')
  for _ in $(seq 60); do [[ $(spire entry show -selector "k8s:pod-uid:$uid" 2>/dev/null | grep -c "Entry ID") == 0 ]] && break; sleep 0.5; done
  t_gone=$(ep)
  log "thu hồi lúc $(date -u -d @"${t_rev%.*}" +%T); entry mất sau $(python3 -c "print(round($t_gone-$t_rev,1))") s; SVID hiện tại hết hạn $na"
  # chờ mTLS bị từ chối liên tục (3 lần) — tối đa TTL + 60 s
  local deny="" wdeny=""
  for _ in $(seq $(( TTL_S + 60 ))); do
    [[ -z $wdeny ]] && wdeny=$(first_after "$M2" "$t_rev" False 3)
    deny=$(first_after "$M1" "$t_rev" False 3); [[ -n $deny ]] && break; sleep 1
  done
  [[ -z $wdeny ]] && wdeny=$(first_after "$M2" "$t_rev" False 3)
  local r2d w2d
  r2d=$(python3 -c "import json,sys; d=json.loads(sys.argv[1] or '{}'); print(round(d['epoch']-$t_rev,1) if d else '')" "$deny")
  w2d=$(python3 -c "import json,sys; d=json.loads(sys.argv[1] or '{}'); print(round(d['epoch']-$t_rev,1) if d else '')" "$wdeny")
  local last_ok; last_ok=$(python3 - "$M1" "$t_rev" <<'PY'
import json, sys
from datetime import datetime
last = None
for l in open(sys.argv[1]):
    if l.startswith("{"):
        r = json.loads(l)
        if datetime.fromisoformat(r["t"].replace("Z", "+00:00")).timestamp() >= float(sys.argv[2]) and r.get("ok"): last = r
print(json.dumps(last or {}))
PY
)
  row id=AT13-03 at=AT-13 track=B layer=workload-api attacker="payment-svc sau khi bị thu hồi (entry bị xóa)" target="SPIRE Agent: X.509 + JWT-SVID mới" \
      expected_decision=deny expected_reason=no_identity_issued actual_decision="$([[ -n $wdeny ]] && echo deny || echo allow)" \
      actual_reason="$(jget reason <<<"$wdeny")" revocation_to_deny_s="$w2d" entry_removed_s="$(python3 -c "print(round($t_gone-$t_rev,1))")" \
      "first_deny:=$wdeny" desc="Agent ngừng cấp danh tính ngay: không còn JWT-SVID mới cho Vault (aud vault), không còn X.509-SVID mới"
  row id=AT13-04 at=AT-13 track=B,C layer=mtls attacker="order-svc gọi payment-svc (mTLS) sau thu hồi" target="payment-svc:8443" \
      expected_decision=deny expected_reason=cert_expired actual_decision="$([[ -n $deny ]] && echo deny || echo allow)" \
      actual_reason="$(jget reason <<<"$deny")" revocation_to_deny_s="$r2d" ttl_s="$TTL_S" within_ttl="$(python3 -c "print('$r2d'!='' and float('$r2d')<=$TTL_S+15)")" \
      svid_not_after_at_revoke="$na" last_ok_server_serial="$(jget server_serial <<<"$last_ok")" last_ok_at="$(jget t <<<"$last_ok")" \
      "first_deny:=$deny" desc="Revocation-to-deny: SVID đã cấp vẫn dùng được tới notAfter (không CRL/OCSP), sau đó mọi bắt tay bị từ chối; mục tiêu ≤ TTL"
  # ---- 4. khôi phục danh tính (TTL gốc 1h) và đo thời gian phục hồi
  t_rest=$(ep)
  kubectl apply -f "$D/cluster-spiffe-ids.yaml" >/dev/null; ttl_reset
  local rec=""
  for _ in $(seq 150); do rec=$(first_after "$M1" "$t_rest" True 3); [[ -n $rec ]] && break; sleep 2; done
  local how=in-place
  if [[ -z $rec ]]; then
    how=pod-restart; log "payment-svc không tự phục hồi — xóa pod để Knative tạo pod mới"
    kubectl -n shop delete pod "$PA" --wait=false >/dev/null
    for _ in $(seq 120); do rec=$(first_after "$M1" "$t_rest" True 3); [[ -n $rec ]] && break; sleep 2; done
  fi
  row id=AT13-05 at="đối chứng AT-13" track=B layer=mtls attacker="vận hành: khôi phục ClusterSPIFFEID payment-svc (TTL 1h)" target="payment-svc:8443" \
      expected_decision=allow expected_reason=recovered actual_decision="$([[ -n $rec ]] && echo allow || echo deny)" \
      actual_reason="$([[ -n $rec ]] && echo recovered || echo not_recovered)" recovery_mode="$how" \
      restore_to_ok_s="$(python3 -c "import json,sys; d=json.loads(sys.argv[1] or '{}'); print(round(d['epoch']-$t_rest,1) if d else '')" "$rec")" \
      "first_ok:=$rec" desc="Cấp lại entry → Agent đẩy SVID mới → service dùng lại được"
  mon_stop m1; mon_stop m2; mon_stop keep; sleep 2; wait 2>/dev/null
  cp "$M1" "$M2" "$S/" 2>/dev/null
  echo "# monitor: $M1 ($(wc -l < "$M1") dòng), $M2 ($(wc -l < "$M2") dòng)" >&2
}

# ------------------------------------------------------------------------------------------------ SPIRE Server ngừng
cmd_spire_down() {
  local OR ST r t0 t1 p1
  OR=$(svc_pod shop order-svc); ST=$(svc_pod security sts)
  local MV="$S/sd-vault.jsonl"
  mon sdv shop "$OR" vault order-svc --interval 2 --max 1200 > "$MV" &
  sleep 6
  log "SPIRE Server → 0 pod"
  t0=$(ep)
  kubectl -n spire-server scale sts spire-server --replicas=0 >/dev/null
  kubectl -n spire-server wait --for=delete pod/spire-server-0 --timeout=120s >/dev/null 2>&1
  sleep 5
  # mTLS thuần (sts /healthz trên :8443 không đụng Vault): bắt tay bằng SVID đã cấp vẫn chạy
  r=$(mtls_once shop "$OR" https://sts.security.svc:8443/healthz "$STS")
  row id=SD-01 at="SPIRE Server ngừng" track=B layer=mtls attacker="order-svc → sts :8443 (SVID đã cấp, Agent còn chạy)" target="sts:8443" \
      expected_decision=allow expected_reason=handshake_ok actual_decision="$([[ $(jget ok <<<"$r") == True ]] && echo allow || echo deny)" \
      actual_reason="$([[ $(jget ok <<<"$r") == True ]] && echo handshake_ok || jget reason <<<"$r")" \
      http_status="$(jget status <<<"$r")" "detail:=$r" desc="Mất SPIRE Server không làm gián đoạn mTLS giữa service đang có SVID (Agent giữ cache, SVID còn hạn)"
  r=$( ( sleep 3 ) | kubectl -n shop exec -i "$OR" -c app -- env MON="$(base64 -w0 "$D/mon.py")" \
       python -W ignore -c 'import os,base64;exec(compile(base64.b64decode(os.environ["MON"]),"mon.py","exec"))' wlapi "spiffe://$TD/gd6/new-audience-$RANDOM" --max 2 --interval 5 2>/dev/null | head -1)
  row id=SD-02 at="SPIRE Server ngừng" track=B layer=workload-api attacker="order-svc xin JWT-SVID cho audience mới" target="SPIRE Agent" \
      expected_decision=deny actual_decision="$([[ $(jget ok <<<"$r") == True ]] && echo allow || echo deny)" actual_reason="$(jget reason <<<"$r")" \
      "detail:=$r" desc="JWT-SVID phải do Server ký: audience chưa có trong cache Agent thì không cấp được khi Server ngừng"
  newpod gd6-sd
  sleep 40
  p1=$(port_open gd6-sd 8443)
  row id=SD-03 at="SPIRE Server ngừng" track=B layer=startup attacker="pod order-svc mới khi Server ngừng (40 s)" target="cổng 8443 của pod" \
      expected_decision=deny expected_reason=no_svid_port_closed actual_decision="$([[ $p1 == open ]] && echo allow || echo deny)" \
      actual_reason="$([[ $p1 == closed ]] && echo no_svid_port_closed || echo "port8443=$p1")" \
      svid_wait_events="$(pod_events gd6-sd | grep -c svid_wait)" desc="Controller không tạo được entry cho pod mới → không SVID → không mở cổng"
  log "SPIRE Server → 1 pod"
  kubectl -n spire-server scale sts spire-server --replicas=1 >/dev/null
  kubectl -n spire-server rollout status sts/spire-server --timeout=300s >/dev/null 2>&1
  t1=$(ep)
  local lis=""
  for _ in $(seq 90); do lis=$(pod_events gd6-sd | first_ts listening); [[ -n $lis ]] && break; sleep 2; done
  p1=$(port_open gd6-sd 8443)
  row id=SD-04 at="SPIRE Server ngừng" track=B layer=startup attacker="pod order-svc mới sau khi Server chạy lại" target="cổng 8443 của pod" \
      expected_decision=allow actual_decision="$([[ $p1 == open ]] && echo allow || echo deny)" actual_reason="port8443=$p1" \
      outage_s="$(python3 -c "print(round($t1-$t0,1))")" server_ready_at="$(date -u -d @"${t1%.*}" +%FT%TZ)" listening_at="$lis" \
      svid_issued_at="$(pod_events gd6-sd | first_ts svid_issued)" desc="Server chạy lại → entry được tạo → pod nhận SVID, mở cổng"
  kubectl -n shop delete pod gd6-sd --wait=false >/dev/null 2>&1
  # đăng nhập Vault MỚI (JWT-SVID mới, aud vault) mỗi 2 s: đo khoảng bị từ chối sau khi Server chạy lại
  local vstat="" 
  for _ in $(seq 240); do   # ổn định = Agent đã chuyển sang JWT ký bằng khóa MỚI (kid khác lúc ngừng) và 20 s gần nhất không lỗi
    vstat=$(python3 - "$MV" "$t0" "$t1" <<'PY'
import json, sys, time
from datetime import datetime
f, t0, t1 = sys.argv[1], float(sys.argv[2]), float(sys.argv[3])
o = {"during_outage": {}, "after_restart": {}, "first_fail_after_restart": None, "last_fail_after_restart": None}
lf = None; last_e = 0; kids_before = set(); kids_after = set(); new_kid_at = None
for l in open(f):
    if not l.startswith("{"): continue
    r = json.loads(l); e = datetime.fromisoformat(r["t"].replace("Z", "+00:00")).timestamp(); last_e = max(last_e, e)
    if e < t0: continue
    k = "during_outage" if e < t1 else "after_restart"
    key = "ok" if r.get("ok") else (r.get("reason") or "error")
    o[k][key] = o[k].get(key, 0) + 1
    kid = r.get("jwt_kid")
    if kid and k == "during_outage": kids_before.add(kid)
    if kid and k == "after_restart" and kid not in kids_before:
        kids_after.add(kid); new_kid_at = new_kid_at or e
    if k == "after_restart" and not r.get("ok"):
        o["first_fail_after_restart"] = o["first_fail_after_restart"] or r["t"]; o["last_fail_after_restart"] = r["t"]; lf = e
o["gap_s"] = round(lf - t1, 1) if lf else 0.0
o["new_key_after_s"] = round(new_kid_at - t1, 1) if new_kid_at else None
o["kids_before"], o["kids_after"] = sorted(kids_before), sorted(kids_after)
o["stable"] = new_kid_at is not None and (lf is None or last_e - lf >= 20) and last_e - new_kid_at >= 10
print(json.dumps(o))
PY
)
    [[ $(jget stable <<<"$vstat") == True ]] && break; sleep 2
  done
  row id=SD-06 at="SPIRE Server ngừng" track=B,H layer=vault attacker="order-svc đăng nhập Vault bằng JWT-SVID mới sau khi Server chạy lại" target="Vault auth/jwt" \
      expected_decision=allow expected_reason=vault_login_recovered actual_decision="$([[ $(jget stable <<<"$vstat") == True ]] && echo allow || echo deny)" \
      actual_reason="$([[ $(jget stable <<<"$vstat") == True ]] && echo vault_login_recovered || echo vault_login_failing)" \
      vault_login_gap_s="$(jget gap_s <<<"$vstat")" \
      "vault_logins:=$vstat" \
      desc="Đăng nhập Vault phục hồi sau khi Server chạy lại. KeyManager memory sinh khóa JWT mới: Vault từ chối (chữ ký lạ) cho tới khi tải lại JWKS từ OIDC Discovery Provider"
  mon_stop sdv
  r=$(mtls_once shop "$OR" https://sts.security.svc:8443/jwks "$STS" 20)
  row id=SD-05 at="SPIRE Server ngừng" track=B layer=mtls attacker="order-svc → sts sau khôi phục" target="sts:8443" \
      expected_decision=allow expected_reason=jwks_200 actual_decision="$([[ $(jget status <<<"$r") == 200 ]] && echo allow || echo deny)" actual_reason="$([[ $(jget status <<<"$r") == 200 ]] && echo jwks_200 || echo "status=$(jget status <<<"$r"),$(jget reason <<<"$r")")" \
      http_status="$(jget status <<<"$r")" desc="Sau khôi phục (CA SPIRE mới do Vault ký, bundle giữ CA cũ): SVID cũ và mới cùng hợp lệ"
}

# ------------------------------------------------------------------------------------------------ AT-15 IMDS
imds_py() {  # NS POD → JSON kết quả thử IMDSv1, IMDSv2 (PUT token, hop limit 1), instance identity, IAM credential
  py_in "$1" "$2" '
import json, urllib.request, urllib.error
B = "http://169.254.169.254"
def go(m, path, h=None):
    try:
        r = urllib.request.urlopen(urllib.request.Request(B + path, method=m, headers=h or {}), timeout=3)
        return {"status": r.status, "bytes": len(r.read())}
    except urllib.error.HTTPError as e:
        return {"status": e.code}
    except Exception as e:
        return {"status": None, "error": type(e).__name__ + ": " + str(e)[:80]}
o = {"v1_instance_id": go("GET", "/latest/meta-data/instance-id")}
t = go("PUT", "/latest/api/token", {"X-aws-ec2-metadata-token-ttl-seconds": "60"})
o["v2_token"] = t
o["v1_identity_document"] = go("GET", "/latest/dynamic/instance-identity/document")
o["v1_iam_credentials"] = go("GET", "/latest/meta-data/iam/security-credentials/")
print(json.dumps(o))'; }
imds_row() {  # ID SYSTEM ATTACKER JSON
  local ok; ok=$(python3 -c 'import json,sys
o=json.loads(sys.argv[1] or "{}")
got=[k for k,v in o.items() if isinstance(v,dict) and v.get("status")==200 and v.get("bytes",0)>0]
print(",".join(got))' "$4")
  row id="$1" at=AT-15 system="$2" track=A layer=imds attacker="$3" target="169.254.169.254 (IMDS)" \
      expected_decision=deny expected_reason=imds_unreachable actual_decision="$([[ -n $ok ]] && echo allow || echo deny)" \
      actual_reason="$([[ -n $ok ]] && echo "got:$ok" || echo imds_unreachable)" "detail:=$4" \
      desc="IMDSv2 bắt buộc + hop limit 1: pod (thêm 1 hop qua CNI) không lấy được token, v1 bị 401; không có IAM instance profile"
}
cmd_at15() {
  local r
  ensure_attacker
  r=$(imds_py_ns rogue gd3-attacker)
  imds_row AT15-01 new "pod rogue (python, không SVID)" "$r"
  r=$(imds_py_ns shop "$(svc_pod shop order-svc)"); imds_row AT15-02 new "pod order-svc bị chiếm (ns shop)" "$r"
  r=$(imds_py_ns p0 "$(pod p0 app=payment-svc)"); imds_row AT15-03 P0 "pod payment-svc P0 (ns p0)" "$r"
  r=$(kubectl -n rogue exec attacker -- sh -c 'wget -q -T 3 -O- http://169.254.169.254/latest/meta-data/instance-id >/dev/null 2>&1 && echo ok || echo fail' 2>/dev/null)
  row id=AT15-04 at=AT-15 system=P0 track=A layer=imds attacker="pod rogue busybox (IMDSv1)" target="169.254.169.254" \
      expected_decision=deny expected_reason=imds_unreachable actual_decision="$([[ $r == ok ]] && echo allow || echo deny)" \
      actual_reason="$([[ $r == ok ]] && echo got:v1 || echo imds_unreachable)" desc="Cùng hạ tầng EC2 nên P0 cũng được bảo vệ ở lớp này"
  # đối chứng từ host (1 hop): token v2 lấy được; không có IAM role
  r=$(python3 - <<'PY'
import json, urllib.request, urllib.error
B = "http://169.254.169.254"
def go(m, path, h=None):
    try:
        r = urllib.request.urlopen(urllib.request.Request(B + path, method=m, headers=h or {}), timeout=3)
        return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, b""
    except Exception as e:
        return None, b""
o = {}
o["v1_instance_id"] = go("GET", "/latest/meta-data/instance-id")[0]
st, tok = go("PUT", "/latest/api/token", {"X-aws-ec2-metadata-token-ttl-seconds": "60"})
o["v2_token"] = st
h = {"X-aws-ec2-metadata-token": tok.decode()} if st == 200 else {}
o["v2_instance_id"] = go("GET", "/latest/meta-data/instance-id", h)[0]
o["v2_iam_credentials"] = go("GET", "/latest/meta-data/iam/security-credentials/", h)[0]
o["v2_hop_limit_note"] = "host = 1 hop"
print(json.dumps(o))
PY
)
  row id=AT15-05 at="đối chứng AT-15" track=A layer=imds attacker="host cp-01 (1 hop, không phải pod)" target="169.254.169.254" \
      expected_decision=allow expected_reason=no_iam_role actual_decision="$([[ $(jget v2_token <<<"$r") == 200 ]] && echo allow || echo deny)" \
      actual_reason="$([[ $(jget v2_iam_credentials <<<"$r") == 404 ]] && echo no_iam_role || echo "iam=$(jget v2_iam_credentials <<<"$r")")" "detail:=$r" \
      desc="Đối chứng: từ host IMDSv2 hoạt động (v1 401) nhưng iam/security-credentials 404 — không có credential AWS nào để lấy"
}
imds_py_ns() { imds_py "$1" "$2"; }
ensure_attacker() {  # kẻ tấn công ns rogue có python (image report-svc), không SVID, không token K8s
  [[ "$(kubectl -n rogue get pod gd3-attacker -o jsonpath='{.status.phase}' 2>/dev/null)" == Running ]] && return
  kubectl -n rogue delete pod gd3-attacker --ignore-not-found --wait >/dev/null 2>&1
  cat <<EOF | kubectl apply -f - >/dev/null
apiVersion: v1
kind: Pod
metadata: {name: gd3-attacker, namespace: rogue, labels: {nt2205.lab/test: gd3-negative}}
spec:
  automountServiceAccountToken: false
  nodeSelector: {nt2205.lab/role: app}
  securityContext: {runAsNonRoot: true, runAsUser: 10001, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: app
      image: $(img report-svc)
      imagePullPolicy: IfNotPresent
      command: ["sleep", "3600"]
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
EOF
  kubectl -n rogue wait --for=condition=Ready pod/gd3-attacker --timeout=120s >/dev/null
}

case "${1:-}" in
  p0) cmd_p0 ;;
  at02) cmd_at02 ;;
  at05) cmd_at05 ;;
  at13) shift; cmd_at13 "$@" ;;
  spire-down) cmd_spire_down ;;
  at15) cmd_at15 ;;
  warm)   # warm start|stop — giữ payment-svc (Knative) ≥ 1 pod trong lúc suite khác (GĐ3) gọi payment-svc-mtls
    if [[ ${2:-start} == start ]]; then
      rm -f "$S/stop.warm"
      ip=$(kubectl -n knative-serving get svc kourier-internal -o jsonpath='{.spec.clusterIP}')
      setsid nohup bash -c 'end=$(( $(date +%s) + 3600 )); while [[ ! -f "$1" && $(date +%s) -lt $end ]]; do
          curl -s -m 5 -o /dev/null -H "Host: payment-svc.shop.svc.cluster.local" "http://$2/healthz"; sleep 3; done' \
        _ "$S/stop.warm" "$ip" >/dev/null 2>&1 < /dev/null &
      p=$(wait_pay); log "payment-svc ấm: ${p:-KHÔNG}"; [[ -n $p ]]
    else
      touch "$S/stop.warm"; log "payment-svc: thôi giữ ấm"
    fi ;;
  logs)
    for x in shop:order-svc shop:report-svc edge:gateway security:sts; do
      kubectl -n "${x%%:*}" logs -l "app.kubernetes.io/name=${x#*:}" -c app --since-time="$2" --tail=-1 --max-log-requests=10 2>/dev/null
    done
    kubectl -n shop logs -l serving.knative.dev/service=payment-svc -c app --since-time="$2" --tail=-1 --max-log-requests=10 2>/dev/null ;;
  *) sed -n '2,13p' "$0"; exit 2 ;;
esac
