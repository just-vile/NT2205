#!/usr/bin/env bash
# GĐ8 — các cảnh demo, chạy TRÊN cp-01 (scripts/gd8.sh đẩy ~/gd8 lên rồi gọi). In ra dạng đọc được cho người xem;
# mọi lệnh tấn công/kiểm tra dùng đúng công cụ và tham số của bộ test đã chạy ở GĐ3–GĐ6
# (scripts/gd3/attack.py, scripts/gd4/probe.py, scripts/gd5/probe5.py) nên kết quả trùng với evidence/D3…D7.
#
#   bash ~/gd8/remote.sh s1          # chuỗi tin cậy Root offline → Vault pki_int → SPIRE → X.509-SVID
#   bash ~/gd8/remote.sh s2 [cold]   # service ≠ instance ≠ host: scale order-svc, payment-svc từ 0 (Knative)
#   bash ~/gd8/remote.sh s3          # AT-01 trên P0 rồi trên kiến trúc mới
#   bash ~/gd8/remote.sh s4          # AT-04 mạo danh bằng SVID hợp lệ, AT-03 CA lạ / trust domain lạ
#   bash ~/gd8/remote.sh s5          # AT-06 phát lại, AT-07 gateway bị chiếm sửa request (RFC 9421)
#   bash ~/gd8/remote.sh s6          # AT-08 authenticated-but-unauthorized, AT-09 OPA ngừng → fail-closed
#   bash ~/gd8/remote.sh s7          # Keycloak → token exchange RFC 8693 (sub/act/aud), AT-10, AT-11
#   bash ~/gd8/remote.sh s8          # AT-12 KEK/DB theo SPIFFE ID, AT-14 kiểm kê secret P0 vs mới
#   bash ~/gd8/remote.sh s10         # tái dựng chuỗi gọi theo trace_id (Loki) của đơn hàng ở cảnh 7
#   bash ~/gd8/remote.sh preflight   # kiểm tra trước buổi demo
#
# Bí mật: mật khẩu user demo đọc từ Secret security/keycloak-users, token chỉ nằm trong biến shell và đi vào pod
# qua stdin của kubectl exec; fmt.py bỏ mọi khóa "_*" (token) trước khi in. API key P0 chỉ đi qua env của exec.
set -uo pipefail
export KUBECONFIG="${KUBECONFIG:-$HOME/.kube/config}"
D="$HOME/gd8"; S="$HOME/gd8-state"; mkdir -p "$S"
TD=nt2205.lab
ORDER=spiffe://$TD/ns/shop/sa/order-svc
PAYMENT=spiffe://$TD/ns/shop/sa/payment-svc
REPORT=spiffe://$TD/ns/shop/sa/report-svc
GATEWAY=spiffe://$TD/ns/edge/sa/gateway
STS=spiffe://$TD/ns/security/sa/sts
KC_TOKEN=https://keycloak-keycloakx-http.security.svc:8443/realms/nt2205/protocol/openid-connect/token
EDGE=https://gateway.edge.svc:9443
PAY_MTLS=https://payment-svc-mtls.shop.svc:8443/payments
PAY_PROXY=http://payment-svc.shop.svc.cluster.local/payments
PAY_LOGICAL=https://payment-svc.shop.svc
STS_TOKEN=https://sts.security.svc:8443/token
P0PAY=http://payment-svc.p0.svc:8080
ROOT_PEM="$(cat "$D/root-ca.crt")"; export ROOT_PEM
BOOT='import sys;CFG_LINE=sys.stdin.readline();exec(compile(sys.stdin.read(),"probe.py","exec"))'

B=$'\033[1m'; DIM=$'\033[2m'; CY=$'\033[36m'; GR=$'\033[32m'; RD=$'\033[31m'; X=$'\033[0m'
title() { printf '\n%s══ %s%s\n' "$B$CY" "$*" "$X"; }
step()  { printf '\n%s── %s%s\n' "$B" "$*" "$X"; }
note()  { printf '   %s%s%s\n' "$DIM" "$*" "$X"; }
expect(){ printf '   mong đợi: %s\n' "$*"; }
cmdline(){ printf '   %s$ %s%s\n' "$DIM" "$*" "$X"; }
F() { python3 "$D/fmt.py" "$@"; }
img() { awk -v s="$1" '$1==s{print $2}' "$D/images.lock"; }

pod() { kubectl -n "$1" get pod -l "$2" --no-headers \
          -o custom-columns='N:.metadata.name,D:.metadata.deletionTimestamp,P:.status.phase' 2>/dev/null \
        | awk '$2=="<none>" && $3=="Running"{print $1; exit}'; }
svc_pod() { pod "$1" "app.kubernetes.io/name=$2"; }
pay_pod() { pod shop serving.knative.dev/service=payment-svc; }
svid_json() { kubectl -n "$1" exec "$2" -c app -- python -c 'import urllib.request;print(urllib.request.urlopen("http://127.0.0.1:8080/svid",timeout=5).read().decode().replace("\n",""))' 2>/dev/null; }

# ---- công cụ của GĐ3/GĐ4/GĐ5 (giống hệt scripts/gd{3,4,5}/remote.sh)
attack() { local ns=$1 p=$2; shift 2; kubectl -n "$ns" exec -i "$p" -c app -- "$@" < "$D/attack.py" 2>/dev/null; }
cli() { local ns=$1 p=$2; shift 2; kubectl -n "$ns" exec "$p" -c app -- python -m trustkit.cli "$@" 2>/dev/null; }
cfg() { python3 - "$@" <<'PY'
import json, os, sys
o = {}
for a in sys.argv[1:]:
    k, v = a.split("=", 1)
    if k.endswith(":"):
        o[k[:-1]] = json.loads(v)
    else:
        o[k] = os.environ.get(v[4:], "") if v.startswith("env:") else v
print(json.dumps(o))
PY
}
run()  { { printf '%s\n' "$3"; cat "$D/probe.py"; }  | kubectl -n "$1" exec -i "$2" -c app -- python -c "$BOOT" 2>/dev/null | grep '^{' | tail -1; }
run5() { { printf '%s\n' "$3"; cat "$D/probe5.py"; } | kubectl -n "$1" exec -i "$2" -c app -- python -c "$BOOT" 2>/dev/null | grep '^{' | tail -1; }
tokof() { python3 -c 'import json,sys; s=sys.stdin.read().strip(); print(json.loads(s).get("_token","") if s else "")'; }
field() { python3 -c 'import json,sys
s=sys.stdin.read().strip(); r=json.loads(s) if s else {}
for k in sys.argv[1].split("."): r=(r or {}).get(k) if isinstance(r,dict) else None
print("" if r is None else r)' "$1"; }
pw() { kubectl -n security get secret keycloak-users -o "jsonpath={.data.$1}" | base64 -d; }
pgq() { kubectl -n data exec -i pg-1 -c postgres -- psql -X -q -At -v ON_ERROR_STOP=1 -d shop 2>&1; }
spire() { kubectl -n spire-server exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server "$@" \
            -socketPath /tmp/spire-server/private/api.sock; }

ensure_attacker() {  # ns rogue, không SVID, không token K8s, image có Python (như GĐ3)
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
      command: ["sleep", "7200"]
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
EOF
  kubectl -n rogue wait --for=condition=Ready pod/gd3-attacker --timeout=120s >/dev/null
}
ensure_user_pod() {  # client người dùng ngoài mesh: ns edge, không có volume SPIFFE CSI, không token K8s (như GĐ4)
  [[ "$(kubectl -n edge get pod gd4-user -o jsonpath='{.status.phase}' 2>/dev/null)" == Running ]] && return
  kubectl -n edge delete pod gd4-user --ignore-not-found --wait >/dev/null 2>&1
  cat <<EOF | kubectl apply -f - >/dev/null
apiVersion: v1
kind: Pod
metadata: {name: gd4-user, namespace: edge, labels: {nt2205.lab/test: gd4-user}}
spec:
  automountServiceAccountToken: false
  nodeSelector: {nt2205.lab/role: app}
  securityContext: {runAsNonRoot: true, runAsUser: 10001, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: app
      image: $(img gateway)
      imagePullPolicy: IfNotPresent
      command: ["sleep", "7200"]
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
EOF
  kubectl -n edge wait --for=condition=Ready pod/gd4-user --timeout=120s >/dev/null
}
wake_payment() {  # Knative: một request qua Kourier để payment-svc có ≥ 1 pod
  local or; or=$(svc_pod shop order-svc)
  kubectl -n shop exec "$or" -c app -- python -c 'import httpx; httpx.get("http://payment-svc.shop.svc.cluster.local/healthz", timeout=60)' >/dev/null 2>&1
  for _ in $(seq 30); do PA=$(pay_pod); [[ -n "$PA" ]] && break; sleep 2; done
}
init() {
  GW=$(svc_pod edge gateway); OR=$(svc_pod shop order-svc); RE=$(svc_pod shop report-svc); ST=$(svc_pod security sts)
  PA=$(pay_pod)
}
usertoken() {  # USER SCOPE → TOKEN (claim in ra, token không in)
  local r; PW="$(pw "$1")"; export PW
  r=$(run edge gd4-user "$(cfg mode=token token_url=$KC_TOKEN username="$1" password=env:PW scope="$2" root_pem=env:ROOT_PEM)")
  unset PW
  TOKEN=$(printf '%s' "$r" | tokof)
  [[ -n "$TOKEN" ]] || printf '   %s✘ Keycloak không cấp token cho %s%s\n' "$RD" "$1" "$X"
  LASTRAW=$r
}

# ================================================================================================= cảnh 1
s1() {
  title "Cảnh 1 — Chuỗi tin cậy: Root CA offline → Intermediate trong Vault → CA SPIRE → X.509-SVID (F0, B0–B3)"
  init
  local t; t=$(mktemp -d)
  kubectl -n shop exec "$OR" -c app -- python -c 'import urllib.request;print(urllib.request.urlopen("http://127.0.0.1:8080/chain.pem").read().decode())' > "$t/chain.pem" 2>/dev/null
  python3 - "$t" <<'PY'
import re, sys
d = sys.argv[1]
pems = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----\n?", open(d + "/chain.pem").read(), re.S)
for n, p in zip(["svid", "spire-ca", "vault-int"], pems):
    open(f"{d}/{n}.pem", "w").write(p)
print(f"   chain order-svc lấy từ Workload API: {len(pems)} chứng chỉ (leaf, CA SPIRE, Intermediate Vault). Root KHÔNG đi kèm chain: nằm trong trust bundle")
PY
  cp "$D/root-ca.crt" "$t/root.pem"
  for c in root vault-int spire-ca svid; do
    step "$(case $c in root) echo 'Root CA offline (khóa P-384 trong SoftHSM2 trên laptop, không có trên cụm)';; vault-int) echo 'Intermediate trong Vault pki_int (Root ký từ CSR)';; spire-ca) echo 'CA của SPIRE Server (UpstreamAuthority = Vault)';; svid) echo 'X.509-SVID của order-svc (leaf, sinh trong pod, TTL ngắn)';; esac)"
    openssl x509 -in "$t/$c.pem" -noout -subject -issuer -dates | sed 's/^/   /'
    openssl x509 -in "$t/$c.pem" -noout -text | grep -E "Public-Key:|NIST CURVE|Signature Algorithm" | sed 's/^ *//' | sort -u | sed 's/^/   /'
    openssl x509 -in "$t/$c.pem" -noout -ext basicConstraints,keyUsage,nameConstraints,subjectAltName 2>/dev/null | grep -v '^X509v3\|^ *$' | sed 's/^ */   /'
  done
  step "openssl verify: leaf → CA SPIRE → Intermediate Vault → Root offline"
  cmdline "openssl verify -x509_strict -CAfile root-ca.crt -untrusted vault-int.pem -untrusted spire-ca.pem svid.pem"
  openssl verify -x509_strict -CAfile "$t/root.pem" -untrusted "$t/vault-int.pem" -untrusted "$t/spire-ca.pem" "$t/svid.pem" 2>&1 | sed 's/^/   /'
  step "Bỏ Intermediate Vault khỏi chain → phải thất bại"
  openssl verify -x509_strict -CAfile "$t/root.pem" -untrusted "$t/spire-ca.pem" "$t/svid.pem" 2>&1 | tail -2 | sed 's/^/   /'
  step "Ánh xạ service ↔ bằng chứng runtime: SPIFFE ID gắn với selector của platform (namespace + service account, + image digest với payment-svc), không gắn IP"
  kubectl get clusterspiffeid payment-svc -o json | python3 -c 'import json,sys
s=json.load(sys.stdin)["spec"]
print("   ClusterSPIFFEID payment-svc:", s["spiffeIDTemplate"].replace("{{ .TrustDomain }}","nt2205.lab"))
for x in s.get("workloadSelectorTemplates",[]): print("     selector", x)'
  note "entry thực tế của pod order-svc đang chạy (Controller Manager sinh cho từng pod; TTL 0 = mặc định server 1 h):"
  spire entry show -spiffeID "$ORDER" -output json 2>/dev/null | python3 -c "$(cat <<'PY'
import json, sys
for e in json.load(sys.stdin).get("entries", []):
    sid = "spiffe://" + e["spiffe_id"]["trust_domain"] + e["spiffe_id"]["path"]
    print(f"   {sid}  x509_svid_ttl={e.get('x509_svid_ttl') or 'mặc định (1 h)'}")
    for x in sorted(f"{x['type']}:{x['value']}" for x in e["selectors"]):
        print(f"     selector {x[:110]}")
    break
PY
)"
  rm -rf "$t"
}

# ================================================================================================= cảnh 2
s2() {
  title "Cảnh 2 — Service ≠ Instance ≠ Host: cùng SPIFFE ID dù pod/IP thay đổi (Track A, B; I1, I2, I8)"
  local n0; n0=$(kubectl -n shop get deploy order-svc -o jsonpath='{.spec.replicas}')
  step "Scale order-svc từ $n0 lên 3 replica: mỗi pod mới tự xin SVID qua Workload API, không có secret nào trong image"
  cmdline "kubectl -n shop scale deploy/order-svc --replicas=3"
  local t0; t0=$(date +%s.%N)
  kubectl -n shop scale deploy/order-svc --replicas=3 >/dev/null
  kubectl -n shop rollout status deploy/order-svc --timeout=180s >/dev/null 2>&1
  note "3 pod Ready sau $(python3 -c "print(round($(date +%s.%N)-$t0,1))") s (Ready ⇒ đã có SVID; pod không mở cổng khi chưa có SVID)"
  printf '   %-38s %-6s %-12s %-46s %s\n' POD NODE POD_IP SPIFFE_ID SERIAL
  for p in $(kubectl -n shop get pod -l app.kubernetes.io/name=order-svc --no-headers -o custom-columns=N:.metadata.name,D:.metadata.deletionTimestamp | awk '$2=="<none>"{print $1}'); do
    local ip; ip=$(kubectl -n shop get pod "$p" -o jsonpath='{.status.podIP}')
    svid_json shop "$p" | python3 -c "import json,sys; d=json.load(sys.stdin); d['pod_ip']='$ip'; print(json.dumps(d))" | F svid
  done
  note "Ba instance khác IP, khác serial/khóa riêng, nhưng cùng một danh tính logic: policy (OPA, Vault, allowed_callers) bám SPIFFE ID nên không phải sửa gì"
  step "Trả order-svc về $n0 replica"
  kubectl -n shop scale deploy/order-svc --replicas="$n0" >/dev/null
  kubectl -n shop rollout status deploy/order-svc --timeout=120s >/dev/null 2>&1; note "xong"

  step "payment-svc (Knative, scale-to-zero): request đầu tiên đánh thức instance mới, SVID cấp trong lúc cold start"
  local ip; ip=$(kubectl -n knative-serving get svc kourier-internal -o jsonpath='{.spec.clusterIP}')
  local npods; npods=$(kubectl -n shop get pod -l serving.knative.dev/service=payment-svc --no-headers 2>/dev/null | wc -l)
  if [[ "${1:-}" == cold && $npods -gt 0 ]]; then
    note "đang có $npods pod; chờ Knative scale về 0 (tối đa 10 phút)…"
    for _ in $(seq 300); do [[ $(kubectl -n shop get pod -l serving.knative.dev/service=payment-svc --no-headers 2>/dev/null | wc -l) == 0 ]] && break; sleep 2; done
    npods=$(kubectl -n shop get pod -l serving.knative.dev/service=payment-svc --no-headers 2>/dev/null | wc -l)
  fi
  if [[ $npods == 0 ]]; then
    note "payment-svc đang 0 pod → gửi một request qua Kourier"
    cmdline "curl -H 'Host: payment-svc.shop.example' http://kourier-internal/svid"
    curl -s -m 60 -o "$S/cold.json" -w '   request đầu tiên (gồm cold start + cấp SVID): %{time_total} s, HTTP %{http_code}\n' -H 'Host: payment-svc.shop.example' "http://$ip/svid"
  else
    note "payment-svc đang có $npods pod (chưa về 0). Chạy 'make gd8-scene N=2 ARGS=cold' để chờ scale-to-zero rồi đo; số đo GĐ6: cold start trung vị 5,87 s có SVID so với 1,37 s không SVID"
  fi
  PA=$(pay_pod)
  if [[ -n $PA ]]; then
    local pip; pip=$(kubectl -n shop get pod "$PA" -o jsonpath='{.status.podIP}')
    svid_json shop "$PA" | python3 -c "import json,sys; d=json.load(sys.stdin); d['pod_ip']='$pip'; print(json.dumps(d))" | F svid
    kubectl -n shop logs "$PA" -c app 2>/dev/null | grep -m1 '"event": "svid_issued"' | F log svid_issued attempts svid_fetch_ms proc_to_svid_ms
  fi
}

# ================================================================================================= cảnh 3
p0_wget() {  # busybox trong rogue/attacker: mã HTTP từ "HTTP/1.1 NNN"
  kubectl -n rogue exec attacker -- env ${P0KEY:+P0KEY="$P0KEY"} sh -c "$1" 2>&1 | grep -oE "HTTP/1\.[01] [0-9]{3}" | tail -1 | awk '{c=$2} END{print c+0}'; }
p0_order() {  # luồng đặt hàng P0 hợp lệ (như GĐ6 P0-00) → order_id
  kubectl -n p0 exec -i "$1" -- python - 2>/dev/null <<'PY'
import json, urllib.request
req = urllib.request.Request("http://order-svc.p0.svc:8080/orders", method="POST", headers={"content-type": "application/json"},
      data=json.dumps({"customer": "alice", "item": "book", "amount": 10, "card_number": "4111111111111111"}).encode())
print(json.loads(urllib.request.urlopen(req, timeout=15).read()).get("order_id", ""))
PY
}
authn_log() {  # SINCE(RFC3339) [EXP_REASON] → sự kiện authn của payment-svc từ mốc đó (lý do phía server)
  sleep 1
  local l; l=$(kubectl -n shop logs "$(pay_pod)" -c app --since-time="$1" 2>/dev/null | grep '"event": "authn"' | tail -1)
  printf '%s\n' "$l" | F log "   ↳ log payment-svc authn" decision reason transport_peer
  if [[ -n ${2:-} ]]; then
    if [[ $l == *"\"reason\": \"$2\""* ]]; then printf '      %s✔ lý do phía server đúng mong đợi (%s)%s\n' "$GR" "$2" "$X"
    else printf '      %s✘ mong đợi lý do server %s%s\n' "$RD" "$2" "$X"; fi
  fi
}
s3() {
  title "Cảnh 3 — AT-01 (I1): pod lạ cùng subnet gọi thẳng payment-svc — tin theo IP và tin theo danh tính"
  ensure_attacker; init
  step "P0 (baseline): payment-svc tin dải IP 10.42.0.0/16 + một API key dùng chung cho cả 3 service"
  local OP RP oid; OP=$(pod p0 app=order-svc); RP=$(pod p0 app=report-svc)
  oid=$(p0_order "$OP")
  note "đơn hàng P0 hợp lệ $oid; kẻ tấn công đọc được env/Secret của MỘT pod P0 bất kỳ (ở đây: report-svc) → có key của cả hệ thống"
  P0KEY=$(kubectl -n p0 exec "$RP" -- printenv API_KEY 2>/dev/null); export P0KEY
  local body="{\"order_id\":\"$oid\",\"amount\":5,\"card_number\":\"4000000000000002\"}" st
  cmdline "kubectl -n rogue exec attacker -- wget --header 'x-api-key: …' --post-data '…' $P0PAY/payments"
  expect "P0: tấn công THÀNH CÔNG (201)"
  st=$(p0_wget "wget -S -O- --header \"x-api-key: \$P0KEY\" --header 'content-type: application/json' --post-data '$body' $P0PAY/payments")
  if [[ $st == 201 ]]; then printf '   %sHTTP %s%s — pod rogue tạo được thanh toán  %s✔ đúng mong đợi (P0 yếu)%s\n' "$B" "$st" "$X" "$GR" "$X"
  else printf '   HTTP %s  %s✘ khác mong đợi%s\n' "$st" "$RD" "$X"; fi
  unset P0KEY
  note "log P0 chỉ có caller_ip: không biết service nào đã gọi"
  step "Kiến trúc mới: cùng pod rogue (cùng subnet, cùng node), không có SVID → gọi listener mTLS của payment-svc"
  wake_payment
  cmdline "attack.py tls $PAY_MTLS --no-cert"
  expect "bắt tay TLS thất bại, không request nào tới ứng dụng; server ghi no_client_certificate"
  local t; t=$(date -u +%FT%TZ)
  attack rogue gd3-attacker python - tls "$PAY_MTLS" --no-cert | F res "" ""
  authn_log "$t" no_client_certificate
  step "Thử thêm: chứng chỉ do CA tự dựng ký, mang đúng SPIFFE ID của order-svc"
  expect "chain_untrusted (chain không về bundle nt2205.lab)"
  t=$(date -u +%FT%TZ)
  attack rogue gd3-attacker python - tls "$PAY_MTLS" --self-signed "$ORDER" | F res "" ""
  authn_log "$t" chain_untrusted
  note "quyết định không có trường source IP nào: trust đến từ chain về bundle + SPIFFE ID của peer"
}

# ================================================================================================= cảnh 4
s4() {
  title "Cảnh 4 — Track C (mTLS): kiểm đúng SPIFFE ID của bên kia, không chỉ 'chứng chỉ do CA của mình ký'"
  ensure_attacker; init; wake_payment
  step "AT-04 (I2, I6): report-svc dùng SVID HỢP LỆ của chính nó gọi POST /payments của payment-svc"
  expect "chain hợp lệ nhưng report-svc không thuộc danh sách bên gọi được phép → 403 caller_not_permitted"
  run shop "$RE" "$(cfg mode=call url=$PAY_MTLS method=POST expect=$PAYMENT 'json:={"order_id":"o-at04","amount":1}')" | F res 403 caller_not_permitted
  step "Chiều ngược lại: order-svc đòi đúng ID payment-svc, nhưng DNS/Service bị trỏ sang gateway"
  expect "client cắt kết nối TRƯỚC khi gửi request (spiffe_id_not_allowed)"
  attack shop "$OR" python - tls https://gateway.edge.svc:8443/payments --svid --expect "$PAYMENT" | F res "" spiffe_id_not_allowed
  step "AT-03 (I9): pod rogue trình chứng chỉ trust domain khác (spiffe://evil.lab/...) với CA riêng"
  local t; t=$(date -u +%FT%TZ)
  attack rogue gd3-attacker python - tls "$PAY_MTLS" --self-signed spiffe://evil.lab/ns/shop/sa/order-svc | F res "" ""
  authn_log "$t" chain_untrusted
  note "không có federation: bundle chỉ gồm Root nt2205.lab → mọi issuer khác bị từ chối (I9 explicit trust)"
  step "Hạ cấp giao thức: client TLS 1.2"
  t=$(date -u +%FT%TZ)
  attack rogue gd3-attacker python - tls "$PAY_MTLS" --tls12 | F res "" ""
  authn_log "$t" tls_version_rejected
}

# ================================================================================================= cảnh 5
s5() {
  title "Cảnh 5 — Track D (RFC 9421 + JWT-SVID): danh tính và toàn vẹn đi xuyên proxy (AT-06, AT-07; I4, I10)"
  ensure_attacker; init; wake_payment
  note "đường order-svc → gateway → Kourier → payment-svc: TLS bị cắt ở proxy, nên request tự mang chữ ký của workload"
  local BUN NOX
  BUN=$(cli shop "$OR" sign --target "$PAY_LOGICAL/payments" --aud "$PAYMENT" --count 6 \
        --json '{"order_id":"o-demo","amount":1000,"currency":"VND"}' -H x-user:alice | base64 -w0)
  G() { attack edge "$GW" env REQS="$BUN" python - httpsig "$PAY_PROXY" "$1"; }
  step "Đối chứng: gateway (bị chiếm) chuyển nguyên request đã ký"
  expect "lớp xác thực chấp nhận chữ ký; PEP sau đó đòi token ủy quyền (GĐ4) → 403 token_required"
  G original#0 | F res 403 token_required
  step "AT-06: phát lại đúng request đó (cùng nonce)"
  G replay#0 | F res 401 nonce_replay
  step "AT-07: sửa body amount 1000 → 999000, giữ Content-Digest đã ký"
  G tamper-body#1 | F res 401 content_digest_mismatch
  step "AT-07: sửa body và tính lại Content-Digest"
  G tamper-body-digest#2 | F res 401 signature_invalid
  step "AT-07: đổi header X-User alice → mallory"
  G tamper-x-user#3 | F res 401 signature_invalid
  step "AT-06: chỉ dùng JWT-SVID đánh cắp (bearer), bỏ chữ ký proof-of-possession"
  G bearer-only#4 | F res 401 signature_missing
  step "AT-06: pod rogue lấy JWT-SVID + chứng chỉ của order-svc từ request bắt được, ký lại bằng khóa của chính nó"
  attack rogue gd3-attacker env REQS="$BUN" python - httpsig "$PAY_PROXY" "victim-cert-own-key#5=$PAY_LOGICAL" | F res 401 signature_invalid
  note "JWT-SVID một mình là bearer; ở đây nó bị gắn với khóa riêng của X.509-SVID qua chữ ký RFC 9421 (sender-constrained), nên đánh cắp token là chưa đủ"
}

# ================================================================================================= cảnh 6
s6() {
  title "Cảnh 6 — Track E: authentication ≠ authorization (AT-08), PDP ngừng → fail-closed (AT-09; I5)"
  ensure_user_pod; init; wake_payment
  step "AT-08: report-svc xác thực mTLS thành công nhưng gọi POST /payments"
  run shop "$RE" "$(cfg mode=call url=$PAY_MTLS method=POST expect=$PAYMENT 'json:={"order_id":"o-at08","amount":1}')" | F res 403 caller_not_permitted
  step "AT-08: gateway gọi thẳng payment-svc (bỏ qua order-svc)"
  run edge "$GW" "$(cfg mode=call url=$PAY_MTLS method=POST expect=$PAYMENT 'json:={"order_id":"o-at08","amount":1}')" | F res 403 caller_not_permitted
  step "Quyết định của OPA trong log payment-svc (reason + policy_version, theo SPIFFE ID)"
  sleep 1
  kubectl -n shop logs "$(pay_pod)" -c app --since=60s 2>/dev/null | grep '"event": "authz"' | tail -2 \
    | F log "authz payment-svc" decision reason caller action policy_version pdp_ms
  step "AT-09: scale OPA về 0, luồng đặt hàng hợp lệ của alice"
  usertoken alice "openid orders:create payments:create"
  local TA=$TOKEN
  trap 'kubectl -n security scale deployment/opa-opa-kube-mgmt --replicas=1 >/dev/null 2>&1' EXIT   # Ctrl+C giữa chừng vẫn khôi phục OPA
  kubectl -n security scale deployment/opa-opa-kube-mgmt --replicas=0 >/dev/null
  kubectl -n security wait --for=delete pod -l app=opa-opa-kube-mgmt --timeout=120s >/dev/null 2>&1 || true
  note "OPA: $(kubectl -n security get pod -l app=opa-opa-kube-mgmt --no-headers 2>/dev/null | wc -l) pod"
  expect "403 pdp_timeout / pdp_unavailable dù token và SVID đều hợp lệ — không mặc định cho phép"
  TK=$TA run edge gd4-user "$(TK=$TA cfg mode=edge url=$EDGE/orders method=POST bearer=env:TK root_pem=env:ROOT_PEM 'json:={"item":"demo","amount":1,"route":"direct"}')" | F res 403 pdp_
  step "Khôi phục OPA → cùng request lại được phép (201)"
  kubectl -n security scale deployment/opa-opa-kube-mgmt --replicas=1 >/dev/null
  kubectl -n security rollout status deployment/opa-opa-kube-mgmt --timeout=180s >/dev/null
  for _ in $(seq 60); do
    [[ "$(kubectl -n security get cm nt2205-authz -o jsonpath='{.metadata.annotations.openpolicyagent\.org/kube-mgmt-status}')" == *ok* ]] && break; sleep 2
  done
  sleep 3
  TK=$TA run edge gd4-user "$(TK=$TA cfg mode=edge url=$EDGE/orders method=POST bearer=env:TK root_pem=env:ROOT_PEM 'json:={"item":"demo-after","amount":1,"route":"direct"}')" | F res 201 ""
  unset TA TOKEN
}

# ================================================================================================= cảnh 7
s7() {
  title "Cảnh 7 — Track F: User → order-svc → payment-svc bằng token exchange RFC 8693 (I7)"
  ensure_user_pod; init; wake_payment
  step "alice đăng nhập Keycloak (OIDC, client shop-cli)"
  usertoken alice "openid orders:create payments:create"
  local TA=$TOKEN
  printf '%s\n' "$LASTRAW" | F claims "access token của alice (Keycloak, ES256)" claims
  step "order-svc đổi token ở sts: subject_token = token alice, actor_token = JWT-SVID của chính order-svc"
  local r; r=$(TK=$TA run shop "$OR" "$(TK=$TA cfg mode=exchange url=$STS_TOKEN expect=$STS subject_token=env:TK audience=$PAYMENT scope=payments:create)")
  printf '%s\n' "$r" | F claims "token ủy quyền do sts cấp (ký ES256 bằng Vault Transit)" issued
  note "sub = alice (subject), act.sub = order-svc (actor), aud chỉ payment-svc, scope hẹp còn payments:create, TTL 120 s, cnf = thumbprint SVID order-svc"
  step "AT-10: order-svc chuyển tiếp NGUYÊN token Keycloak của alice tới payment-svc"
  TK=$TA run shop "$OR" "$(TK=$TA cfg mode=call url=$PAY_MTLS method=POST expect=$PAYMENT bearer=env:TK 'json:={"order_id":"o-at10","amount":1}')" | F res 401 delegation_typ_invalid
  step "AT-11: xin scope rộng hơn token gốc (thêm payments:read)"
  TK=$TA run shop "$OR" "$(TK=$TA cfg mode=exchange url=$STS_TOKEN expect=$STS subject_token=env:TK audience=$PAYMENT scope='payments:create payments:read')" | F res 400 scope_exceeds_subject
  step "AT-11: xin token cho audience khác (report-svc)"
  TK=$TA run shop "$OR" "$(TK=$TA cfg mode=exchange url=$STS_TOKEN expect=$STS subject_token=env:TK audience=$REPORT scope=payments:create)" | F res 400 exchange_target_not_allowed
  step "AT-11: report-svc trình token ủy quyền cấp cho order-svc"
  local DT; DT=$(TK=$TA run shop "$OR" "$(TK=$TA cfg mode=exchange url=$STS_TOKEN expect=$STS subject_token=env:TK audience=$PAYMENT scope=payments:create)" | tokof); export DT
  run shop "$RE" "$(cfg mode=call url=$PAY_MTLS method=POST expect=$PAYMENT bearer=env:DT 'json:={"order_id":"o-at11","amount":1}')" | F res 401 delegation_actor_mismatch
  unset DT
  step "Luồng dương đầy đủ: alice → gateway → order-svc → sts → payment-svc (Vault Transit + PostgreSQL)"
  r=$(TK=$TA run edge gd4-user "$(TK=$TA cfg mode=edge url=$EDGE/orders method=POST bearer=env:TK root_pem=env:ROOT_PEM 'json:={"item":"demo-book","amount":120000,"route":"direct"}')")
  printf '%s\n' "$r" | F res 201 ""
  printf '%s' "$r" | field trace_id > "$S/last-trace"
  printf '   order_id=%s  (trace_id lưu ở ~/gd8-state/last-trace cho cảnh 10)\n' "$(printf '%s' "$r" | field body.order_id)"
  unset TA TOKEN
}

# ================================================================================================= cảnh 8
s8() {
  title "Cảnh 8 — Track G/H: khóa và secret gắn với SPIFFE ID (AT-12, AT-14; I3, I6)"
  ensure_attacker; init; wake_payment
  local s P T W; s=$(printf "SELECT payment_id||'|'||tenant||'|'||wdek FROM shop.payments WHERE tenant='t-alpha' ORDER BY created_at DESC LIMIT 1;\n" | pgq | tail -1)
  IFS='|' read -r P T W <<<"$s"; export W
  [[ -n "$W" ]] || { printf '   %s✘ chưa có thanh toán t-alpha — chạy cảnh 7 trước%s\n' "$RD" "$X"; return 1; }
  note "mẫu: thanh toán $P ($T); số thẻ lưu dạng envelope AES-256-GCM, DEK bọc bằng payments-kek (Vault Transit): wDEK ${W:0:20}…"
  local DEC='[{"op":"decrypt"}]'
  step "AT-12: report-svc đăng nhập Vault bằng JWT-SVID của chính nó, rồi unwrap DEK của payments"
  expect "login OK (policy report-svc), decrypt → 403 permission denied"
  run5 shop "$RE" "$(cfg root_pem=env:ROOT_PEM mode=vault role=report-svc wdek=env:W tenant="$T" payment_id="$P" "ops:=$DEC")" | F res 403 "permission denied"
  step "AT-12: report-svc đăng nhập role payment-svc bằng JWT-SVID của chính nó"
  run5 shop "$RE" "$(cfg root_pem=env:ROOT_PEM mode=vault role=payment-svc "ops:=$DEC")" | F res "40[03]" ""
  step "AT-12: pod rogue tự ký JWT mạo danh sub = payment-svc"
  run5 rogue gd3-attacker "$(cfg root_pem=env:ROOT_PEM mode=vault role=payment-svc forge="$PAYMENT" "ops:=$DEC")" | F res "40[03]" ""
  step "AT-12: report-svc đọc thẳng bảng payments bằng credential DB động của nó"
  run5 shop "$RE" "$(cfg root_pem=env:ROOT_PEM mode=db role=report-svc 'sql:=["SELECT payment_id, wdek FROM shop.payments LIMIT 1"]')" | F res "" 42501
  step "Đối chứng: report-svc chỉ đọc được view tổng hợp; user DB do Vault cấp động (TTL)"
  run5 shop "$RE" "$(cfg root_pem=env:ROOT_PEM mode=db role=report-svc 'sql:=["SELECT * FROM shop.payments_daily LIMIT 3","SELECT current_user"]')" \
    | F dbuser
  unset W
  step "AT-14: kiểm kê Secret Kubernetes mà pod của từng service tham chiếu (P0 so với 5 service mới)"
  { kubectl -n p0 get pods -o json; kubectl get pods -A -l 'app.kubernetes.io/name in (order-svc,report-svc,gateway,sts)' -o json
    kubectl -n shop get pods -l serving.knative.dev/service=payment-svc -o json; } | python3 -c "$(cat <<'PY'
import json, sys
dec = json.JSONDecoder(); s = sys.stdin.read(); i = 0; items = []
while i < len(s):
    while i < len(s) and s[i].isspace():
        i += 1
    if i >= len(s):
        break
    o, i = dec.raw_decode(s, i); items += o["items"]
for p in items:
    m = p["metadata"]; name = m.get("labels", {}).get("app.kubernetes.io/name") or m.get("labels", {}).get("serving.knative.dev/service") or m.get("labels", {}).get("app")
    env, vol = set(), set()
    for c in p["spec"]["containers"]:
        for e in c.get("envFrom") or []:
            if e.get("secretRef"): env.add("envFrom←" + e["secretRef"]["name"])
        for e in c.get("env") or []:
            ref = (e.get("valueFrom") or {}).get("secretKeyRef")
            if ref: env.add(e["name"] + "←" + ref["name"])
    for v in p["spec"].get("volumes") or []:
        if v.get("secret"): vol.add(v["secret"]["secretName"])
    tag = "P0 " if m["namespace"] == "p0" else "mới"
    print(f"   {tag} {m['namespace']:6} {name:12} env secret: {', '.join(sorted(env)) or '0':22} volume secret: {', '.join(sorted(vol)) or '0'}")
PY
)"
  note "ngoại lệ gateway-edge-tls: chứng chỉ TLS biên do pki_int cấp cho client NGOÀI mesh (không phải credential gọi service khác)"
  note "secret của thành phần nền tảng (Keycloak admin/DB, mật khẩu user demo, grafana-admin) nằm ngoài 5 service — rủi ro tồn dư R-11 (docs/GD7/10-evaluation.md)"
  note "gitleaks repo + lịch sử git + /app trong image: 0 phát hiện (docs/GD6/evidence/secrets-*.txt; chạy lại: make gd5-secrets)"
}

# ================================================================================================= cảnh 10
s10() {
  title "Cảnh 10 — I10: tái dựng chuỗi gọi theo danh tính (user → gateway → order-svc → sts → payment-svc → key/DB)"
  local tr; tr=$(cat "$S/last-trace" 2>/dev/null)
  [[ -n "$tr" ]] || { printf '   %s✘ chưa có trace — chạy cảnh 7 trước%s\n' "$RD" "$X"; return 1; }
  note "trace_id=$tr (W3C traceparent do client gửi, mọi service ghi lại)"
  local since until; since=$(date -u -d '-45 min' +%FT%TZ); until=$(date -u -d '+1 min' +%FT%TZ)
  cmdline "loki_dump.py '{namespace=~\"shop|edge|security\", container=\"app\"} |= \"$tr\"'"
  python3 "$D/loki_dump.py" "{namespace=~\"shop|edge|security\", container=\"app\"} |= \"$tr\"" "$since" "$until" 2>/dev/null | F events "$tr"
}

# ================================================================================================= preflight
preflight() {
  local bad=0
  chk() { if eval "$2" >/dev/null 2>&1; then printf '   %s✔%s %s\n' "$GR" "$X" "$1"; else printf '   %s✘%s %s\n' "$RD" "$X" "$1"; bad=1; fi; }
  title "Preflight — điều kiện để chạy demo trực tiếp"
  chk "3 node Ready" '[[ $(kubectl get nodes --no-headers | grep -c " Ready ") == 3 ]]'
  chk "Vault unsealed" 'kubectl -n security exec vault-0 -c vault -- vault status -format=json | grep -q "\"sealed\": false"'
  chk "SPIRE Server + 2 Agent chạy" '[[ $(kubectl -n spire-server get pod spire-server-0 -o jsonpath="{.status.phase}") == Running && $(kubectl -n spire-system get pod -l app.kubernetes.io/name=agent --no-headers | grep -c Running) -ge 2 ]]'
  chk "6 ClusterSPIFFEID (5 service + OIDC)" '[[ $(kubectl get clusterspiffeid --no-headers | wc -l) -ge 6 ]]'
  chk "ClusterSPIFFEID payment-svc không còn TTL diễn tập" '[[ -z $(kubectl get clusterspiffeid payment-svc -o jsonpath="{.spec.ttl}") ]]'
  for x in shop:order-svc shop:report-svc edge:gateway security:sts; do
    chk "${x#*:} Running" "[[ -n \$(svc_pod ${x%%:*} ${x#*:}) ]]"
  done
  chk "ksvc payment-svc Ready" '[[ $(kubectl -n shop get ksvc payment-svc -o jsonpath="{.status.conditions[?(@.type==\"Ready\")].status}") == True ]]'
  chk "OPA 1 pod + policy nạp ok" '[[ $(kubectl -n security get deploy opa-opa-kube-mgmt -o jsonpath="{.status.readyReplicas}") == 1 && "$(kubectl -n security get cm nt2205-authz -o jsonpath="{.metadata.annotations.openpolicyagent\.org/kube-mgmt-status}")" == *ok* ]]'
  chk "Keycloak Running" '[[ -n $(kubectl -n security get pod -l app.kubernetes.io/name=keycloakx --no-headers | grep Running) ]]'
  chk "PostgreSQL pg-1 Running" '[[ $(kubectl -n data get pod pg-1 -o jsonpath="{.status.phase}") == Running ]]'
  chk "Loki + Grafana Running" '[[ $(kubectl -n observability get pod --no-headers | grep -E "^(loki|grafana)" | grep -c Running) -ge 2 ]]'
  chk "P0 baseline (3 pod) + rogue/attacker" '[[ $(kubectl -n p0 get pod --no-headers | grep -c Running) -ge 3 && $(kubectl -n rogue get pod attacker -o jsonpath="{.status.phase}") == Running ]]'
  chk "order-svc trả /svid với id_match=true" 'svid_json shop $(svc_pod shop order-svc) | grep -q "\"id_match\":true"'
  ensure_attacker; ensure_user_pod
  chk "pod demo rogue/gd3-attacker và edge/gd4-user sẵn sàng" '[[ -n $(pod rogue nt2205.lab/test=gd3-negative) && -n $(pod edge nt2205.lab/test=gd4-user) ]]'
  return $bad
}

case "${1:-}" in
  s1|s3|s4|s5|s6|s7|s8|s10|preflight) "$1" ;;
  s2) shift; s2 "$@" ;;
  *) sed -n '2,20p' "$0"; exit 2 ;;
esac
