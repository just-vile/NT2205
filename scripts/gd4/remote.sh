#!/usr/bin/env bash
# Chạy TRÊN cp-01 (scripts/gd4.sh đẩy ~/gd4 lên rồi gọi). Mỗi ca kiểm thử in MỘT dòng JSON: id, at, track, layer,
# actor (ai gọi), target, expected_status, expected_reason, desc + kết quả thực tế của scripts/gd4/probe.py.
#   bash ~/gd4/remote.sh verify       # luồng dương: user → gateway(:9443) → order-svc → sts → payment-svc (2 đường)
#   bash ~/gd4/remote.sh authz        # authenticated-but-unauthorized (AT-08), forward token (AT-10), leo quyền (AT-11)
#   bash ~/gd4/remote.sh failclosed   # AT-09: OPA 0 pod, rồi NetworkPolicy chặn OPA → mọi request bị từ chối (pdp_*)
#   bash ~/gd4/remote.sh logs SINCE   # log JSON của 5 service từ mốc thời gian (RFC 3339)
#
# Bí mật: mật khẩu user demo đọc từ Secret security/keycloak-users, token giữ trong biến shell; chỉ đi vào pod qua
# stdin của kubectl exec (dòng cấu hình đầu tiên). Dòng kết quả đã bỏ mọi khóa "_*" (token) trước khi in.
set -uo pipefail
export KUBECONFIG="${KUBECONFIG:-$HOME/.kube/config}"
D="$HOME/gd4"
TD=nt2205.lab
ORDER=spiffe://$TD/ns/shop/sa/order-svc
PAYMENT=spiffe://$TD/ns/shop/sa/payment-svc
REPORT=spiffe://$TD/ns/shop/sa/report-svc
GATEWAY=spiffe://$TD/ns/edge/sa/gateway
STS=spiffe://$TD/ns/security/sa/sts
KC_TOKEN=https://keycloak-keycloakx-http.security.svc:8443/realms/nt2205/protocol/openid-connect/token
EDGE=https://gateway.edge.svc:9443
ORDERS=https://order-svc.shop.svc:8443/orders
REPORTS=https://report-svc.shop.svc:8443/reports/summary
PAY_MTLS=https://payment-svc-mtls.shop.svc:8443/payments
PAY_VIA_GW=https://gateway.edge.svc:8443/payments
PAY_LOGICAL=https://payment-svc.shop.svc
STS_TOKEN=https://sts.security.svc:8443/token
STS_JWKS=https://sts.security.svc:8443/jwks
ROOT_PEM="$(cat "$D/root-ca.crt")"; export ROOT_PEM
img() { awk -v s="$1" '$1==s{print $2}' "$D/images.lock"; }
BOOT='import sys;CFG_LINE=sys.stdin.readline();exec(compile(sys.stdin.read(),"probe.py","exec"))'

pod() { kubectl -n "$1" get pod -l "$2" --no-headers \
          -o custom-columns='N:.metadata.name,D:.metadata.deletionTimestamp,P:.status.phase' \
        | awk '$2=="<none>" && $3=="Running"{print $1; exit}'; }
svc_pod() { pod "$1" "app.kubernetes.io/name=$2"; }
pay_pod() { pod shop serving.knative.dev/service=payment-svc; }

# cfg k=v k:=<json> k=env:VAR → JSON một dòng (giá trị bí mật lấy từ biến môi trường, không qua argv)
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
# run NS POD CFG → dòng JSON kết quả cuối cùng của probe (có thể chứa _token: chỉ dùng trong shell)
run() { { printf '%s\n' "$3"; cat "$D/probe.py"; } | kubectl -n "$1" exec -i "$2" -c app -- python -c "$BOOT" 2>/dev/null \
          | grep '^{' | tail -1; }
tokof() { python3 -c 'import json,sys; s=sys.stdin.read().strip(); print(json.loads(s).get("_token","") if s else "")'; }
field() { python3 -c 'import json,sys
s=sys.stdin.read().strip(); r=json.loads(s) if s else {}
for k in sys.argv[1].split("."): r=(r or {}).get(k) if isinstance(r,dict) else None
print("" if r is None else r)' "$1"; }
meta() { python3 -c 'import json,sys; print(json.dumps(dict(zip(["id","at","track","layer","actor","target","expected_status","expected_reason","desc"], sys.argv[1:])), ensure_ascii=False))' "$@"; }
# emit META ← stdin: dòng kết quả. Bỏ khóa "_*", thêm actual_reason (reason ở body/WWW-Authenticate) và pass.
emit() { python3 -c 'import json,re,sys
m=json.loads(sys.argv[1]); s=sys.stdin.read().strip()
r=json.loads(s.splitlines()[-1]) if s else {"status":None,"error":"no output"}
def strip(x):
    if isinstance(x,dict): return {k:strip(v) for k,v in x.items() if not k.startswith("_")}
    if isinstance(x,list): return [strip(v) for v in x]
    return x
r=strip(r); b=r.get("body") if isinstance(r.get("body"),dict) else {}
reason=b.get("reason") or b.get("error_description") or b.get("delegation_reason") or b.get("error")
w=r.get("www_authenticate") or ""
mm=re.search(r"error_description=\"([^\"]+)\"",w)
if mm and not reason: reason=mm.group(1)
if r.get("status") is None: reason=r.get("error_type")
pay=b.get("payment") if isinstance(b.get("payment"),dict) else {}
out={**m, **{k:v for k,v in r.items() if k not in m}, "actual_status":r.get("status"), "actual_reason":reason,
     "policy_version":b.get("policy_version") or pay.get("policy_version")}
es=str(m.get("expected_status","")); er=m.get("expected_reason") or ""
out["pass"]=(es=="" or str(r.get("status"))==es) and (er=="" or (reason or "").startswith(er) or er in json.dumps(b))
print(json.dumps(out, ensure_ascii=False))' "$1"; }

ensure_user_pod() {  # client người dùng ngoài mesh: ns edge, KHÔNG có volume SPIFFE CSI (không SVID), không token K8s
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
ensure_attacker() {  # kẻ tấn công ns rogue, không SVID (GĐ3 tạo; tạo lại nếu thiếu)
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
mint() {  # SVID thật của order-svc do SPIRE Server ký (pod khác, khóa khác) — "token dùng từ pod khác"
  kubectl -n spire-server exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server x509 mint \
    -spiffeID "$ORDER" -ttl "$1" -socketPath /tmp/spire-server/private/api.sock 2>/dev/null \
    | awk '/^X509-SVID:/{f=1;next} /^Private key:/{f=2;next} /^Root CAs:/{f=0} f'
}
pw() { kubectl -n security get secret keycloak-users -o "jsonpath={.data.$1}" | base64 -d; }

# usertoken ID USER SCOPE DESC → in dòng bằng chứng; đặt biến TOKEN
usertoken() {
  local r; PW="$(pw "$2")"; export PW
  r=$(run edge gd4-user "$(cfg mode=token token_url=$KC_TOKEN username="$2" password=env:PW scope="$3" root_pem=env:ROOT_PEM)")
  unset PW
  TOKEN=$(printf '%s' "$r" | tokof)
  printf '%s\n' "$r" | emit "$(meta "$1" "" F keycloak "user:$2" keycloak 200 "" "$4")"
}
init() {
  ensure_user_pod; ensure_attacker
  GW=$(svc_pod edge gateway); OR=$(svc_pod shop order-svc); RE=$(svc_pod shop report-svc); ST=$(svc_pod security sts)
  # payment-svc có thể đang 0 pod: một request qua Kourier để bật (retention 5 phút đủ cho cả loạt test)
  kubectl -n shop exec "$OR" -c app -- python -c 'import httpx; httpx.get("http://payment-svc.shop.svc.cluster.local/healthz", timeout=60)' >/dev/null 2>&1
  for _ in $(seq 30); do PA=$(pay_pod); [[ -n "$PA" ]] && break; sleep 2; done
  echo "# pods gateway=$GW order=$OR report=$RE sts=$ST payment=${PA:-none} user=edge/gd4-user attacker=rogue/gd3-attacker" >&2
}

edge_call() {  # ID AT LAYER USER-LABEL METHOD PATH JSON EXP_STATUS EXP_REASON DESC [mutate] — token: $TOKEN
  local a=(mode=edge url="$EDGE$6" method="$5" bearer=env:TK root_pem=env:ROOT_PEM)
  [[ -n "$7" ]] && a+=("json:=$7")
  [[ -n "${11:-}" ]] && a+=("mutate=${11}")
  TK="$TOKEN" run edge gd4-user "$(TK="$TOKEN" cfg "${a[@]}")" \
    | emit "$(meta "$1" "$2" E "$3" "$4 → gateway:9443" "$6" "$8" "$9" "${10}")"
}

cmd_verify() {
  init
  usertoken G4-T01 alice "openid orders:create payments:create" "Token Keycloak alice (customer, t-alpha), aud order-svc"
  local TA=$TOKEN
  usertoken G4-T02 bob "openid orders:create payments:create" "Token Keycloak bob (customer, t-beta)"
  local TB=$TOKEN
  usertoken G4-T03 carol "openid reports:read" "Token Keycloak carol (analyst), aud report-svc"
  local TC=$TOKEN
  TOKEN=$TA; local r
  r=$(TK=$TA run edge gd4-user "$(TK=$TA cfg mode=edge url=$EDGE/orders method=POST bearer=env:TK root_pem=env:ROOT_PEM 'json:={"item":"book","amount":120000,"route":"direct"}')")
  printf '%s\n' "$r" | emit "$(meta G4-01 "" E+F chain "user:alice" "gateway → order-svc → sts → payment-svc (mTLS trực tiếp)" 201 "" "Luồng dương đường direct: PEP allow ở order-svc/sts/payment-svc, token ủy quyền 2 phút")"
  OID=$(printf '%s' "$r" | field body.order_id)
  TOKEN=$TA; edge_call G4-02 "" chain user:alice POST /orders '{"item":"pen","amount":15000,"route":"proxy"}' 201 "" \
    "Luồng dương đường proxy: order-svc → gateway(:8443, PEP route) → Kourier → payment-svc (RFC 9421 phủ Authorization)"
  TOKEN=$TB; edge_call G4-03 "" chain user:bob POST /orders '{"item":"lamp","amount":99000,"route":"direct"}' 201 "" "Luồng dương user khác tenant (t-beta)"
  TOKEN=$TC; edge_call G4-04 "" chain user:carol GET /reports/summary "" 200 "" "carol đọc báo cáo: gateway → report-svc (PEP reports read)"
  TOKEN=$TA; edge_call G4-05 "" chain user:alice GET "/orders/$OID" "" 200 "" "alice đọc đơn của chính tenant mình"
  # JWKS của sts (payment-svc/order-svc tải qua mTLS); chỉ khóa công khai
  run shop "$OR" "$(cfg mode=call url=$STS_JWKS expect=$STS)" | emit "$(meta G4-06 "" F sts order-svc sts/jwks 200 "" "JWKS của sts (ES256, kid = thumbprint RFC 7638 của khóa Transit)")"
}

cmd_authz() {
  init
  local TA TA2 TA1 TC TB r DT
  usertoken G4-T01 alice "openid orders:create payments:create" "Token alice (orders:create payments:create)"; TA=$TOKEN
  usertoken G4-T04 alice "openid orders:create payments:create payments:read" "Token alice có thêm payments:read"; TA2=$TOKEN
  usertoken G4-T05 alice "openid orders:create" "Token alice CHỈ orders:create (không đồng ý cho thanh toán)"; TA1=$TOKEN
  usertoken G4-T02 bob "openid orders:create payments:create" "Token bob (t-beta)"; TB=$TOKEN
  usertoken G4-T03 carol "openid reports:read" "Token carol (analyst)"; TC=$TOKEN
  usertoken G4-T07 carol "openid reports:read payments:read" "Token carol có payments:read (analyst được cấp)"; local TCP=$TOKEN
  usertoken G4-T06 carol "openid orders:create reports:read" "carol xin orders:create nhưng không có vai trò customer"; local TCX=$TOKEN

  # ---------- AT-08: SVID hợp lệ (xác thực OK) nhưng không có quyền ----------
  run shop "$RE" "$(cfg mode=call url=$PAY_MTLS method=POST expect=$PAYMENT 'json:={"order_id":"o-at08","amount":1}')" \
    | emit "$(meta AT08-01 AT-08 E pep report-svc "payment-svc POST /payments" 403 caller_not_permitted "report-svc (SVID hợp lệ) gọi tạo thanh toán qua mTLS")"
  TK=$TA run shop "$RE" "$(TK=$TA cfg mode=call url=$ORDERS method=POST expect=$ORDER bearer=env:TK 'json:={"item":"x","amount":1}')" \
    | emit "$(meta AT08-02 AT-08 E pep report-svc "order-svc POST /orders" 403 caller_not_permitted "report-svc cầm token hợp lệ của alice (aud order-svc) gọi order-svc")"
  run edge "$GW" "$(cfg mode=call url=$PAY_MTLS method=POST expect=$PAYMENT 'json:={"order_id":"o-at08","amount":1}')" \
    | emit "$(meta AT08-03 AT-08 E pep gateway "payment-svc POST /payments" 403 caller_not_permitted "gateway gọi thẳng payment-svc")"
  TK=$TC run shop "$OR" "$(TK=$TC cfg mode=call url=$REPORTS expect=$REPORT bearer=env:TK)" \
    | emit "$(meta AT08-04 AT-08 E pep order-svc "report-svc GET /reports" 403 caller_not_permitted "order-svc cầm token carol (aud report-svc) đọc báo cáo")"
  run shop "$RE" "$(cfg mode=call url=$PAY_VIA_GW method=POST expect=$GATEWAY 'json:={"order_id":"o-at08","amount":1}')" \
    | emit "$(meta AT08-05 AT-08 E pep report-svc "gateway route /payments" 403 caller_not_permitted "report-svc dùng route proxy /payments của gateway")"
  run shop "$RE" "$(cfg mode=call url=$STS_JWKS expect=$STS)" \
    | emit "$(meta AT08-06 AT-08 E pep report-svc "sts GET /jwks" 403 caller_not_permitted "report-svc đọc JWKS của sts")"
  r=$(TK=$TA run edge gd4-user "$(TK=$TA cfg mode=edge url=$EDGE/orders method=POST bearer=env:TK root_pem=env:ROOT_PEM 'json:={"item":"tenant-test","amount":1000,"route":"direct"}')")
  printf '%s\n' "$r" | emit "$(meta AT08-07a "" chain chain user:alice "gateway → order-svc" 201 "" "alice tạo đơn (để thử đọc chéo tenant)")"
  local OID; OID=$(printf '%s' "$r" | field body.order_id)
  TOKEN=$TB; edge_call AT08-07 AT-08 pep user:bob GET "/orders/$OID" "" 403 tenant_mismatch \
    "bob (t-beta) đọc đơn của alice (t-alpha): xác thực đủ, khác tenant"
  TOKEN=$TCX; edge_call AT08-08 AT-08 token user:carol POST /orders '{"item":"x","amount":1}' 401 user_token_audience_mismatch \
    "carol không có vai trò customer → Keycloak không cấp scope orders:create (và aud order-svc)"
  TOKEN=$TA1; edge_call AT08-09 AT-11 sts user:alice POST /orders '{"item":"x","amount":1,"route":"direct"}' 403 scope_exceeds_subject \
    "token alice không có payments:create → sts từ chối đổi (order-svc không tự cấp được quyền thanh toán)"
  TOKEN=""; edge_call AT08-10 "" edge user:anonymous POST /orders '{"item":"x","amount":1}' 401 bearer_missing "Không có token người dùng ở biên"

  # ---------- AT-10: chuyển tiếp token người dùng thay vì token ủy quyền ----------
  TK=$TA run shop "$OR" "$(TK=$TA cfg mode=call url=$PAY_MTLS method=POST expect=$PAYMENT bearer=env:TK 'json:={"order_id":"o-at10","amount":1}')" \
    | emit "$(meta AT10-01 AT-10 F token order-svc "payment-svc (mTLS)" 401 delegation_typ_invalid "order-svc chuyển tiếp nguyên token Keycloak của alice tới payment-svc")"
  TK=$TA run shop "$OR" "$(TK=$TA cfg mode=call url=$PAY_VIA_GW method=POST expect=$GATEWAY sign=1 logical=$PAY_LOGICAL aud=$PAYMENT bearer=env:TK 'json:={"order_id":"o-at10","amount":1}')" \
    | emit "$(meta AT10-02 AT-10 F token order-svc "payment-svc (gateway → Kourier, RFC 9421)" 401 delegation_typ_invalid "như trên qua đường proxy")"
  run shop "$OR" "$(cfg mode=call url=$PAY_MTLS method=POST expect=$PAYMENT 'json:={"order_id":"o-at10","amount":1}')" \
    | emit "$(meta AT10-03 AT-10 E pep order-svc "payment-svc (mTLS)" 403 token_required "order-svc gọi payment-svc không kèm token ủy quyền")"

  # ---------- AT-11: leo thang đặc quyền ở sts ----------
  X() {  # ID POD-NS POD CFG... -- EXP_STATUS EXP_REASON DESC ACTOR
    local id=$1 ns=$2 p=$3 c=$4 es=$5 er=$6 desc=$7 actor=$8
    run "$ns" "$p" "$c" | emit "$(meta "$id" AT-11 F sts "$actor" "sts POST /token" "$es" "$er" "$desc")"
  }
  export TK=$TA
  X AT11-01 shop "$OR" "$(cfg mode=exchange url=$STS_TOKEN expect=$STS subject_token=env:TK audience=$PAYMENT scope="payments:create payments:read")" \
    400 scope_exceeds_subject "Xin scope rộng hơn token người dùng (payments:read)" order-svc
  X AT11-02 shop "$OR" "$(cfg mode=exchange url=$STS_TOKEN expect=$STS subject_token=env:TK audience=$PAYMENT scope="orders:create")" \
    400 exchange_scope_not_delegable "Xin scope không ủy quyền được cho payment-svc (orders:create)" order-svc
  X AT11-03 shop "$OR" "$(cfg mode=exchange url=$STS_TOKEN expect=$STS subject_token=env:TK audience=$REPORT scope="payments:create")" \
    400 exchange_target_not_allowed "Xin token cho audience khác (report-svc)" order-svc
  X AT11-04 shop "$OR" "$(cfg mode=exchange url=$STS_TOKEN expect=$STS subject_token=env:TK audience=$STS scope="payments:create")" \
    400 exchange_target_not_allowed "Xin token cho chính sts" order-svc
  X AT11-05 shop "$OR" "$(cfg mode=exchange url=$STS_TOKEN expect=$STS subject_token=env:TK audience=$PAYMENT scope="payments:create" mutate=tamper-scope)" \
    400 subject_token_signature_invalid "Sửa claim scope trong token người dùng (giữ chữ ký)" order-svc
  X AT11-06 shop "$OR" "$(cfg mode=exchange url=$STS_TOKEN expect=$STS subject_token=env:TK audience=$PAYMENT scope="payments:create" mutate=alg-none)" \
    400 subject_token_alg_not_allowed "Token người dùng alg=none" order-svc
  export TK=$TCP
  X AT11-07 shop "$RE" "$(cfg mode=exchange url=$STS_TOKEN expect=$STS subject_token=env:TK audience=$PAYMENT scope="payments:read")" \
    403 caller_not_permitted "report-svc (SVID hợp lệ) đổi token carol lấy quyền payment-svc" report-svc
  # actor token bị đánh cắp: JWT-SVID (aud sts) của order-svc dùng từ report-svc
  r=$(run shop "$OR" "$(cfg mode=jwtsvid aud=$STS)"); export AT=$(printf '%s' "$r" | tokof); export TK=$TA
  X AT11-08 shop "$RE" "$(cfg mode=exchange url=$STS_TOKEN expect=$STS subject_token=env:TK actor_token=env:AT audience=$PAYMENT scope="payments:create")" \
    400 actor_mismatch "report-svc trình JWT-SVID của order-svc làm actor_token (bị đánh cắp)" report-svc
  unset AT
  # token ủy quyền làm subject_token (ủy quyền lồng nhau)
  r=$(TK=$TA run shop "$OR" "$(TK=$TA cfg mode=exchange url=$STS_TOKEN expect=$STS subject_token=env:TK audience=$PAYMENT scope=payments:create)")
  printf '%s\n' "$r" | emit "$(meta AT11-09a "" F sts order-svc "sts POST /token" 200 "" "Cấp token ủy quyền (dùng làm subject_token ở AT11-09)")"
  export TK=$(printf '%s' "$r" | tokof)
  X AT11-09 shop "$OR" "$(cfg mode=exchange url=$STS_TOKEN expect=$STS subject_token=env:TK audience=$PAYMENT scope="payments:create")" \
    400 subject_token "Dùng token ủy quyền làm subject_token (đổi lồng nhau)" order-svc

  # ---------- AT-11: dùng sai token ủy quyền tại payment-svc ----------
  P() {  # ID NS POD URL EXPECT EXP_STATUS EXP_REASON DESC ACTOR [extra cfg...]
    local id=$1 ns=$2 p=$3 url=$4 ex=$5 es=$6 er=$7 desc=$8 actor=$9; shift 9
    run "$ns" "$p" "$(cfg mode=call url="$url" method=POST expect="$ex" bearer=env:DT 'json:={"order_id":"o-at11","amount":1}' "$@")" \
      | emit "$(meta "$id" AT-11 F payment "$actor" "payment-svc POST /payments" "$es" "$er" "$desc")"
  }
  newdt() {  # token ủy quyền mới (order-svc, alice) → DT; $1 = scope
    local rr; rr=$(TK=${2:-$TA} run shop "$OR" "$(TK=${2:-$TA} cfg mode=exchange url=$STS_TOKEN expect=$STS subject_token=env:TK audience=$PAYMENT scope="$1")")
    DT=$(printf '%s' "$rr" | tokof); export DT
    printf '%s\n' "$rr" | emit "$(meta "$3" "" F sts order-svc "sts POST /token" 200 "" "Cấp token ủy quyền cho ca $4")"
  }
  newdt payments:create "$TA" AT11-10a "phát lại"
  P AT11-10 shop "$OR" $PAY_MTLS $PAYMENT 201 "" "Dùng token ủy quyền 2 lần (lần 2 ở repeats[0]: delegation_jti_replay)" order-svc repeat:=2
  newdt payments:create "$TA" AT11-11a "token ở workload khác"
  P AT11-11 shop "$RE" $PAY_MTLS $PAYMENT 401 delegation_actor_mismatch "report-svc trình token ủy quyền cấp cho order-svc" report-svc
  P AT11-12 shop "$OR" $PAY_MTLS $PAYMENT 401 delegation_signature_invalid "Sửa scope trong token ủy quyền (giữ chữ ký)" order-svc mutate=tamper-scope
  P AT11-13 shop "$OR" $PAY_MTLS $PAYMENT 401 delegation_alg_not_allowed "Token ủy quyền alg=none" order-svc mutate=alg-none
  # cùng SPIFFE ID order-svc nhưng pod khác (SVID mint, khóa khác) → cnf không khớp
  MINT="$(mint 300s)"; export MINT
  P AT11-14 rogue gd3-attacker $PAY_MTLS $PAYMENT 401 delegation_cnf_mismatch "Token order-svc dùng từ pod khác mang SVID order-svc khác (cnf x5t#S256)" "rogue (SVID order-svc mint)" pem=env:MINT
  unset MINT
  newdt payments:create "$TA" AT11-15a "dùng đúng (đối chứng cho AT11-14)"
  P AT11-15 shop "$OR" $PAY_MTLS $PAYMENT 201 "" "Đối chứng: chính token đó ở đúng pod order-svc" order-svc
  newdt payments:read "$TA2" AT11-16a "scope payments:read"
  P AT11-16 shop "$OR" $PAY_MTLS $PAYMENT 403 scope_insufficient "Token ủy quyền scope payments:read dùng để tạo thanh toán" order-svc
  newdt payments:create "$TA" AT11-17a "hết hạn"
  echo "# chờ 130 s cho token ủy quyền hết hạn (TTL 120 s + leeway 5 s)" >&2; sleep 130
  P AT11-17 shop "$OR" $PAY_MTLS $PAYMENT 401 delegation_expired "Token ủy quyền quá 2 phút (130 s sau khi cấp)" order-svc
  unset DT TK
}

cmd_failclosed() {
  init
  local TA r
  usertoken G4-T01 alice "openid orders:create payments:create" "Token alice"; TA=$TOKEN; export TK=$TA
  TOKEN=$TA; edge_call AT09-00 AT-09 chain user:alice POST /orders '{"item":"before","amount":1,"route":"direct"}' 201 "" "Đối chứng trước khi tắt OPA"
  # token ủy quyền cấp khi OPA còn chạy, dùng khi OPA đã tắt
  r=$(run shop "$OR" "$(cfg mode=exchange url=$STS_TOKEN expect=$STS subject_token=env:TK audience=$PAYMENT scope=payments:create)")
  printf '%s\n' "$r" | emit "$(meta AT09-00a "" F sts order-svc "sts POST /token" 200 "" "Cấp token ủy quyền khi OPA còn chạy (dùng ở AT09-02)")"
  export DT=$(printf '%s' "$r" | tokof)
  echo "# AT-09a: scale OPA về 0" >&2
  kubectl -n security scale deployment/opa-opa-kube-mgmt --replicas=0 >/dev/null
  kubectl -n security wait --for=delete pod -l app=opa-opa-kube-mgmt --timeout=120s >/dev/null 2>&1 || true
  kubectl -n security get endpoints opa-opa-kube-mgmt -o jsonpath='{"# endpoints OPA: "}{.subsets}{"\n"}' >&2
  TOKEN=$TA; edge_call AT09-01 AT-09 pep user:alice POST /orders '{"item":"x","amount":1,"route":"direct"}' 403 pdp_ "OPA 0 pod (Service không endpoint, SYN bị bỏ → hết 1 s): order-svc từ chối dù token hợp lệ"
  run shop "$OR" "$(cfg mode=call url=$PAY_MTLS method=POST expect=$PAYMENT bearer=env:DT 'json:={"order_id":"o-at09","amount":1}')" \
    | emit "$(meta AT09-02 AT-09 E pep order-svc "payment-svc POST /payments" 403 pdp_ "Token ủy quyền hợp lệ (cấp trước) nhưng PDP không trả lời")"
  run shop "$OR" "$(cfg mode=exchange url=$STS_TOKEN expect=$STS subject_token=env:TK audience=$PAYMENT scope=payments:create)" \
    | emit "$(meta AT09-03 AT-09 F sts order-svc "sts POST /token" 503 pdp_ "sts không cấp token khi PDP không trả lời")"
  run shop "$RE" "$(cfg mode=call url=$PAY_MTLS method=POST expect=$PAYMENT 'json:={"order_id":"o-at09","amount":1}')" \
    | emit "$(meta AT09-04 AT-09 E pep report-svc "payment-svc POST /payments" 403 pdp_ "Ca AT-08 khi OPA tắt: vẫn từ chối (lý do pdp_unavailable)")"
  TOKEN=$TA; edge_call AT09-05 AT-09 pep user:alice GET /orders/o-none "" 403 pdp_ "GET đơn khi OPA tắt"
  echo "# khôi phục OPA" >&2
  kubectl -n security scale deployment/opa-opa-kube-mgmt --replicas=1 >/dev/null
  kubectl -n security rollout status deployment/opa-opa-kube-mgmt --timeout=180s >/dev/null
  for _ in $(seq 60); do
    [[ "$(kubectl -n security get cm nt2205-authz -o jsonpath='{.metadata.annotations.openpolicyagent\.org/kube-mgmt-status}')" == *ok* ]] && break; sleep 2
  done
  sleep 3
  echo "# AT-09b: NetworkPolicy chặn ingress tới OPA" >&2
  cat <<'EOF' | kubectl apply -f - >/dev/null
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: gd4-at09-block-opa, namespace: security, labels: {nt2205.lab/test: gd4-at09}}
spec:
  podSelector: {matchLabels: {app: opa-opa-kube-mgmt}}
  policyTypes: [Ingress]
  ingress: []
EOF
  sleep 5
  TOKEN=$TA; edge_call AT09-06 AT-09 pep user:alice POST /orders '{"item":"x","amount":1,"route":"direct"}' 403 pdp_ "OPA chạy nhưng bị NetworkPolicy chặn (kube-router REJECT → kết nối bị từ chối) → từ chối"
  kubectl -n security delete networkpolicy gd4-at09-block-opa >/dev/null
  sleep 5
  TOKEN=$TA; edge_call AT09-07 AT-09 chain user:alice POST /orders '{"item":"after","amount":1,"route":"direct"}' 201 "" "Sau khi khôi phục OPA: lại cho phép"
  unset DT TK
}

case "${1:-}" in
  verify|authz|failclosed) "cmd_$1" ;;
  logs)
    for x in shop:order-svc shop:report-svc edge:gateway security:sts; do
      kubectl -n "${x%%:*}" logs -l "app.kubernetes.io/name=${x#*:}" -c app --since-time="$2" --tail=-1 --max-log-requests=10 2>/dev/null
    done
    kubectl -n shop logs -l serving.knative.dev/service=payment-svc -c app --since-time="$2" --tail=-1 --max-log-requests=10 2>/dev/null ;;
  *) sed -n '2,10p' "$0"; exit 2 ;;
esac
