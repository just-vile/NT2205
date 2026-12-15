#!/usr/bin/env bash
# Chạy TRÊN cp-01 (scripts/gd5.sh đẩy ~/gd5 lên rồi gọi). Mỗi ca kiểm thử in MỘT dòng JSON (id, at, track H, layer,
# actor, target, expected_status/expected_reason (regex), desc, kết quả thực tế, check, pass).
#   bash ~/gd5/remote.sh verify         # luồng dương GĐ5: đơn/thanh toán lưu ở PostgreSQL (envelope, user DB động)
#   bash ~/gd5/remote.sh keys           # AT-12: report-svc (và service khác) không dùng được payments-kek; quyền DB
#   bash ~/gd5/remote.sh tamper         # AT-12b: superuser DB sửa/hoán đổi ciphertext, wDEK, tenant → không giải được
#   bash ~/gd5/remote.sh dbcreds-pre|dbcreds-post   # credential DB động; thu hồi lease (laptop) ở giữa
#   bash ~/gd5/remote.sh rotate-pre|rotate-mid|rotate-post   # xoay KEK (laptop: vault.sh rotate-kek [retire] ở giữa)
#   bash ~/gd5/remote.sh secrets        # kiểm kê env/volume Secret của pod (tên, không giá trị) — so với P0
#   bash ~/gd5/remote.sh logs SINCE [rewrap]   # log JSON của 5 service (+ log Job rewrap) từ mốc thời gian (RFC 3339)
#   bash ~/gd5/remote.sh vaultlogs SINCE   # audit device của Vault (stdout vault-0), chỉ dòng JSON audit
#
# Bí mật: mật khẩu user demo đọc từ Secret security/keycloak-users, token giữ trong biến shell, vào pod qua stdin
# (dòng cấu hình đầu tiên). Token Vault/mật khẩu DB chỉ tồn tại trong pod probe (scripts/gd5/probe5.py), không in.
# Trạng thái giữa các bước (payment_id, wDEK cũ — là ciphertext) ở ~/gd5-state (ngoài repo).
set -uo pipefail
export KUBECONFIG="${KUBECONFIG:-$HOME/.kube/config}"
D="$HOME/gd5"; S="$HOME/gd5-state"; mkdir -p "$S"; chmod 700 "$S"
TD=nt2205.lab
ORDER=spiffe://$TD/ns/shop/sa/order-svc
PAYMENT=spiffe://$TD/ns/shop/sa/payment-svc
STS=spiffe://$TD/ns/security/sa/sts
KC_TOKEN=https://keycloak-keycloakx-http.security.svc:8443/realms/nt2205/protocol/openid-connect/token
EDGE=https://gateway.edge.svc:9443
PAY_MTLS=https://payment-svc-mtls.shop.svc:8443/payments
STS_TOKEN=https://sts.security.svc:8443/token
ROOT_PEM="$(cat "$D/root-ca.crt")"; export ROOT_PEM
img() { awk -v s="$1" '$1==s{print $2}' "$D/images.lock"; }
BOOT='import sys;CFG_LINE=sys.stdin.readline();exec(compile(sys.stdin.read(),"probe.py","exec"))'
L() { python3 "$D/lib.py" "$@"; }
cfg() { L cfg "$@"; }
meta() { L meta "$@"; }
emit() { L emit "$@"; }
field() { L field "$1"; }
tokof() { L tok; }

pod() { kubectl -n "$1" get pod -l "$2" --no-headers \
          -o custom-columns='N:.metadata.name,D:.metadata.deletionTimestamp,P:.status.phase' \
        | awk '$2=="<none>" && $3=="Running"{print $1; exit}'; }
svc_pod() { pod "$1" "app.kubernetes.io/name=$2"; }
pay_pod() { pod shop serving.knative.dev/service=payment-svc; }

# run NS POD CFG → dòng JSON cuối của probe GĐ4 (HTTP/mTLS/token); run5 → probe GĐ5 (Vault/DB)
run()  { { printf '%s\n' "$3"; cat "$D/probe.py"; }  | kubectl -n "$1" exec -i "$2" -c app -- python -c "$BOOT" 2>>"$S/probe-stderr.log" | grep '^{' | tail -1; }
run5() { { printf '%s\n' "$3"; cat "$D/probe5.py"; } | kubectl -n "$1" exec -i "$2" -c app -- python -c "$BOOT" 2>>"$S/probe-stderr.log" | grep '^{' | tail -1; }
# psql superuser (postgres, qua kubectl exec — vai trò "DBA/kẻ tấn công có quyền DB"): SQL ở stdin, -At
pgq() { kubectl -n data exec -i pg-1 -c postgres -- psql -X -q -At -v ON_ERROR_STOP=1 -d shop 2>&1; }

ensure_user_pod() {  # client người dùng ngoài mesh (như GĐ4): ns edge, không SVID, không token K8s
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
ensure_attacker() {  # ns rogue, không SVID (GĐ3)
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
pw() { kubectl -n security get secret keycloak-users -o "jsonpath={.data.$1}" | base64 -d; }

usertoken() {  # ID USER SCOPE DESC → dòng bằng chứng; đặt TOKEN
  local r; PW="$(pw "$2")"; export PW
  r=$(run edge gd4-user "$(cfg mode=token token_url=$KC_TOKEN username="$2" password=env:PW scope="$3" root_pem=env:ROOT_PEM)")
  unset PW
  TOKEN=$(printf '%s' "$r" | tokof)
  printf '%s\n' "$r" | emit "$(meta "$1" "" H keycloak "user:$2" keycloak 200 "" "$4")"
}
wake_payment() {
  kubectl -n shop exec "$OR" -c app -- python -c 'import httpx; httpx.get("http://payment-svc.shop.svc.cluster.local/healthz", timeout=60)' >/dev/null 2>&1
  for _ in $(seq 30); do PA=$(pay_pod); [[ -n "$PA" ]] && break; sleep 2; done
}
init() {
  ensure_user_pod; ensure_attacker
  GW=$(svc_pod edge gateway); OR=$(svc_pod shop order-svc); RE=$(svc_pod shop report-svc); ST=$(svc_pod security sts)
  wake_payment
  echo "# pods gateway=$GW order=$OR report=$RE sts=$ST payment=${PA:-none}" >&2
}
tokens() {
  usertoken G5-T01 alice "openid orders:create payments:create" "Token alice (t-alpha) tạo đơn/thanh toán"; TA=$TOKEN
  usertoken G5-T02 alice "openid orders:create payments:create payments:read" "Token alice có payments:read (đọc lại thanh toán)"; TAR=$TOKEN
}

# order ID AT ACTOR TOKEN JSON EXP_STATUS DESC [CHECK] → LAST = kết quả (body.payment.payment_id ...)
order() {
  LAST=$(TK=$4 run edge gd4-user "$(TK=$4 cfg mode=edge url=$EDGE/orders method=POST bearer=env:TK root_pem=env:ROOT_PEM "json:=$5")")
  printf '%s\n' "$LAST" | emit "$(meta "$1" "$2" H chain "$3" "gateway → order-svc → sts → payment-svc (Transit + PostgreSQL)" "$6" "" "$7")" "${8:-}"
}
# payread ID AT USER-LABEL USER-TOKEN PID EXP_STATUS EXP_REASON DESC [CHECK]: order-svc đổi token payments:read
# (sts, RFC 8693) rồi GET /payments/PID qua mTLS — payment-svc đọc DB, kiểm PEP (owner_tenant), mở envelope.
payread() {
  local r dt i note=""
  for i in 1 2; do
    r=$(TK=$4 run shop "$OR" "$(TK=$4 cfg mode=exchange url=$STS_TOKEN expect=$STS subject_token=env:TK audience=$PAYMENT scope=payments:read)")
    dt=$(printf '%s' "$r" | tokof)
    if [[ -z $dt ]]; then
      printf '%s\n' "$r" | emit "$(meta "$1" "$2" H sts order-svc "sts POST /token (payments:read)" 200 "" "đổi token đọc thất bại")"; return
    fi
    wake_payment
    LAST=$(DT=$dt run shop "$OR" "$(DT=$dt cfg mode=call url=$PAY_MTLS/$5 expect=$PAYMENT bearer=env:DT)")
    # Token ủy quyền gắn cnf = thumbprint SVID order-svc lúc đổi; nếu SVID xoay giữa hai lần exec → payment-svc từ
    # chối đúng thiết kế (GĐ4). Thử lại một lần với token mới và ghi chú vào mô tả ca.
    [[ "$(printf '%s' "$LAST" | field body.reason)" == delegation_cnf_mismatch && $i == 1 && "$7" != delegation_cnf_mismatch ]] || break
    note=" [thử lại 1 lần: SVID order-svc xoay giữa lúc đổi token và lúc gọi → delegation_cnf_mismatch]"
  done
  printf '%s\n' "$LAST" | emit "$(meta "$1" "$2" H envelope "order-svc thay mặt $3" "payment-svc GET /payments/$5" "$6" "$7" "$8$note")" "${9:-}"
}
# vcase ID AT LAYER ACTOR TARGET NS POD EXP_STATUS EXP_REASON DESC CHECK -- cfg probe5 ...
vcase() {
  local id=$1 at=$2 layer=$3 actor=$4 target=$5 ns=$6 p=$7 es=$8 er=$9 desc=${10} chk=${11}; shift 11
  LAST=$(run5 "$ns" "$p" "$(cfg root_pem=env:ROOT_PEM "$@")")
  printf '%s\n' "$LAST" | emit "$(meta "$id" "$at" H "$layer" "$actor" "$target" "$es" "$er" "$desc")" "$chk"
}
# sqlcase ID AT ACTOR TARGET DESC CHECK ← SQL (stdin, dòng cuối trả về một JSON)
sqlcase() { LAST=$(pgq | L wrap); printf '%s\n' "$LAST" | emit "$(meta "$1" "$2" H db "$3" "$4" 200 "" "$5")" "$6"; }
latest_payment() {  # TENANT [KEK_VERSION] → "pid|tenant|wdek" (wDEK là ciphertext, không phải bí mật)
  printf "SELECT payment_id||'|'||tenant||'|'||wdek FROM shop.payments WHERE tenant='%s' %s ORDER BY created_at DESC LIMIT 1;\n" \
    "$1" "${2:+AND kek_version=$2}" | pgq | tail -1
}
pay_of() { printf '%s' "$LAST" | field body.payment.payment_id; }

ROWS_SQL="SELECT json_build_object(
  'total', (SELECT count(*) FROM shop.payments),
  'by_kek_version', (SELECT json_object_agg(kek_version, n) FROM (SELECT kek_version, count(*) n FROM shop.payments GROUP BY 1) v),
  'orders_with_payment_body', (SELECT count(*) FROM shop.orders WHERE doc->'payment' ?| array['amount','currency','user','subject']),
  'plaintext_hits', (SELECT count(*) FROM shop.payments WHERE position(convert_to('amount','UTF8') in ct) > 0
                        OR position(convert_to('currency','UTF8') in ct) > 0 OR position(convert_to('alice','UTF8') in ct) > 0),
  'rows', (SELECT json_agg(x) FROM (SELECT payment_id, tenant, alg, aad_version, octet_length(nonce) AS nonce_len,
             octet_length(ct) AS ct_len, encode(substr(ct,1,8),'hex')||'…' AS ct_head, left(wdek, 12)||'…' AS wdek_head,
             kek_version, created_by, rewrapped_at FROM shop.payments ORDER BY created_at DESC LIMIT 5) x));"

# ============================================================== verify
cmd_verify() {
  init; tokens
  usertoken G5-T03 bob "openid orders:create payments:create" "Token bob (t-beta)"; local TB=$TOKEN
  usertoken G5-T04 carol "openid reports:read" "Token carol (analyst)"; local TC=$TOKEN
  local ENV_OK='b["payment"]["storage"]["alg"]=="A256GCM" and b["payment"]["storage"]["wdek_prefix"].startswith("vault:v") and b["payment"]["db_user"].startswith("v-payment-svc-") and b["db_user"].startswith("v-order-svc-")'
  order G5-01 "" user:alice "$TA" '{"item":"book","amount":120000,"route":"direct"}' 201 \
    "Tạo đơn (direct): payment-svc sinh DEK AES-256-GCM, bọc bằng payments-kek (Transit, context = tenant|payment_id), ghi DB bằng user động" "$ENV_OK"
  local P1; P1=$(pay_of); local OID; OID=$(printf '%s' "$LAST" | field body.order_id)
  printf '%s\n' "$P1" > "$S/verify-p1"
  order G5-02 "" user:alice "$TA" '{"item":"pen","amount":15000,"route":"proxy"}' 201 "Tạo đơn qua đường proxy (gateway → Kourier)" "$ENV_OK"
  order G5-03 "" user:bob "$TB" '{"item":"lamp","amount":99000,"route":"direct"}' 201 "Tenant khác (t-beta)" "$ENV_OK and b['payment']['tenant']=='t-beta'"
  payread G5-04 "" alice "$TAR" "$P1" 200 "" "Đọc lại thanh toán: unwrap DEK (Transit) + AES-GCM mở bản ghi → số tiền gốc" \
    'b["amount"]==120000 and b["user"]=="alice" and b["storage"]["kek_version"]>=1 and b["db_user_created"].startswith("v-payment-svc-")'
  TOKEN=$TC; LAST=$(TK=$TC run edge gd4-user "$(TK=$TC cfg mode=edge url=$EDGE/reports/summary method=GET bearer=env:TK root_pem=env:ROOT_PEM)")
  printf '%s\n' "$LAST" | emit "$(meta G5-05 "" H db user:carol "gateway → report-svc (view tổng hợp)" 200 "" "report-svc đọc view shop.payments_daily/orders_daily bằng user DB động riêng (không chạm bảng thanh toán/KEK)")" \
    'str(b.get("db_user","")).startswith("v-report-svc-")'
  TOKEN=$TA; LAST=$(TK=$TA run edge gd4-user "$(TK=$TA cfg mode=edge url=$EDGE/orders/$OID method=GET bearer=env:TK root_pem=env:ROOT_PEM)")
  printf '%s\n' "$LAST" | emit "$(meta G5-06 "" H db user:alice "gateway → order-svc GET /orders/$OID" 200 "" "Đơn đọc lại từ PostgreSQL (không còn lưu trong bộ nhớ)")"
  echo "$ROWS_SQL" | sqlcase G5-07 "" "postgres (superuser)" "shop.payments" \
    "Superuser DB chỉ thấy ciphertext: ct/nonce/wDEK (vault:vN), không có trường tiền/người dùng ở dạng rõ (kể cả bản sao trong shop.orders)" \
    'res["plaintext_hits"]==0 and res["orders_with_payment_body"]==0 and all(x["wdek_head"].startswith("vault:v") and x["nonce_len"]==12 for x in res["rows"])'
  printf '%s\n' "SELECT json_build_object('order_id', order_id, 'payment', doc->'payment') FROM shop.orders WHERE order_id = '$OID';" \
    | sqlcase G5-08 "" "postgres (superuser)" "shop.orders $OID" \
    "Đơn hàng chỉ lưu tham chiếu thanh toán (payment_id, kek_version) — không chép dữ liệu thanh toán ra ngoài envelope" \
    'set(res["payment"]) <= {"payment_id","created_at","policy_version","kek_version"} and res["payment"]["payment_id"].startswith("p-")'
}

# ============================================================== AT-12
cmd_keys() {
  init
  local s P T W; s=$(latest_payment t-alpha); IFS='|' read -r P T W <<<"$s"; export W
  [[ -n "$W" ]] || { echo "chưa có thanh toán t-alpha — chạy verify trước" >&2; return 1; }
  echo "# mẫu: $P ($T), wdek ${W:0:12}…" >&2
  local DEC='[{"op":"decrypt"}]' DENY='permission denied'
  # report-svc: đăng nhập được bằng JWT-SVID của chính nó (role report-svc), nhưng policy không có payments-kek
  vcase AT12-01 AT-12 vault report-svc "transit/decrypt/payments-kek" shop "$RE" 403 "$DENY" \
    "report-svc unwrap wDEK thật (context đúng) bằng token của chính nó" 'r["login"]["status"]==200 and r["login"]["policies"]==["report-svc"]' \
    mode=vault role=report-svc wdek=env:W tenant="$T" payment_id="$P" "ops:=$DEC"
  vcase AT12-02 AT-12 vault report-svc "transit/encrypt/payments-kek" shop "$RE" 403 "$DENY" "report-svc wrap DEK mới bằng payments-kek" "" \
    mode=vault role=report-svc tenant="$T" payment_id="$P" 'ops:=[{"op":"encrypt"}]'
  vcase AT12-03 AT-12 vault report-svc "transit/rewrap/payments-kek" shop "$RE" 403 "$DENY" "report-svc rewrap" "" \
    mode=vault role=report-svc wdek=env:W tenant="$T" payment_id="$P" 'ops:=[{"op":"rewrap"}]'
  vcase AT12-04 AT-12 vault report-svc "transit/keys/payments-kek" shop "$RE" 403 "$DENY" "report-svc đọc metadata khóa" "" \
    mode=vault role=report-svc 'ops:=[{"op":"keyinfo"}]'
  vcase AT12-05 AT-12 vault report-svc "auth/jwt/login role=payment-svc" shop "$RE" "40[03]" "invalid subject" \
    "report-svc đăng nhập role payment-svc bằng JWT-SVID của chính nó (sub ≠ bound_subject)" \
    'r["login"]["status"] in (400,403) and not r["results"]' mode=vault role=payment-svc "ops:=$DEC"
  vcase AT12-06 AT-12 vault report-svc "database/creds/payment-svc" shop "$RE" 403 "$DENY" "report-svc xin credential DB của payment-svc" "" \
    mode=vault role=report-svc 'ops:=[{"op":"creds","role":"payment-svc"}]'
  vcase AT12-07 AT-12 vault report-svc "transit/sign/audit-anchor-payment-svc" shop "$RE" 403 "$DENY" \
    "report-svc ký điểm neo audit thay payment-svc (khóa neo tách theo service)" "" \
    mode=vault role=report-svc 'ops:=[{"op":"sign","key":"audit-anchor-payment-svc"}]'
  vcase AT12-08 AT-12 db report-svc "shop.payments (SELECT)" shop "$RE" 403 42501 "report-svc đọc thẳng bảng thanh toán bằng user DB động" "" \
    mode=db role=report-svc 'sql:=["SELECT payment_id, wdek FROM shop.payments LIMIT 1"]'
  vcase AT12-09 "" db report-svc "shop.payments_daily, orders_daily" shop "$RE" 200 "" "Đối chứng: report-svc chỉ đọc được view tổng hợp" \
    'r["db"]["ssl"] and R[-1]["rows"][0][0].startswith("v-report-svc-")' \
    mode=db role=report-svc 'sql:=["SELECT * FROM shop.payments_daily LIMIT 3","SELECT * FROM shop.orders_daily LIMIT 3","SELECT current_user"]'
  # service khác cũng không có KEK
  vcase AT12-10 AT-12 vault order-svc "transit/decrypt/payments-kek" shop "$OR" 403 "$DENY" "order-svc unwrap wDEK" "" \
    mode=vault role=order-svc wdek=env:W tenant="$T" payment_id="$P" "ops:=$DEC"
  vcase AT12-11 AT-12 vault sts "transit/decrypt/payments-kek" security "$ST" 403 "$DENY" "sts unwrap wDEK" "" \
    mode=vault role=sts wdek=env:W tenant="$T" payment_id="$P" "ops:=$DEC"
  vcase AT12-12 AT-12 vault gateway "transit/decrypt/payments-kek" edge "$GW" 403 "$DENY" "gateway unwrap wDEK" "" \
    mode=vault role=gateway wdek=env:W tenant="$T" payment_id="$P" "ops:=$DEC"
  vcase AT12-13 AT-12 vault "report-svc (JWT tự ký)" "auth/jwt/login role=payment-svc" shop "$RE" "40[03]" "signature" \
    "JWT ES256 tự ký mạo danh sub = payment-svc (không phải SPIRE ký)" 'not r["results"]' \
    mode=vault role=payment-svc forge="$PAYMENT" "ops:=$DEC"
  vcase AT12-14 AT-12 vault "rogue (không SVID)" "auth/jwt/login role=payment-svc" rogue gd3-attacker "40[03]" "signature" \
    "Pod ns rogue (không SVID) tự ký JWT mạo danh payment-svc" 'not r["results"]' \
    mode=vault role=payment-svc forge="$PAYMENT" "ops:=$DEC"
  vcase AT12-15 AT-12 vault payment-svc "auth/jwt/login aud=sts" shop "$PA" "40[03]" "audience" \
    "JWT-SVID thật của payment-svc nhưng aud = sts (token cấp cho dịch vụ khác) → Vault từ chối" 'not r["results"]' \
    mode=vault role=payment-svc aud="$STS" "ops:=$DEC"
  # payment-svc: đúng chủ khóa — đúng context thì được, sai context thì Transit từ chối (derived key)
  vcase AT12-16 "" vault payment-svc "transit/decrypt/payments-kek" shop "$PA" 200 "" "Đối chứng: payment-svc unwrap đúng context (tenant|payment_id)" \
    'R[0]["plaintext_bytes"]==32 and r["login"]["policies"]==["payment-svc"]' \
    mode=vault role=payment-svc wdek=env:W tenant="$T" payment_id="$P" "ops:=$DEC"
  vcase AT12-17 AT-12 vault payment-svc "transit/decrypt/payments-kek (context sai)" shop "$PA" 400 "message authentication failed" \
    "payment-svc unwrap wDEK với context tenant khác (t-beta) — khóa dẫn xuất HKDF theo context" "" \
    mode=vault role=payment-svc wdek=env:W tenant=t-beta payment_id="$P" "ops:=$DEC"
  vcase AT12-18 "" vault payment-svc "transit/keys/payments-kek" shop "$PA" 200 "" "payment-svc đọc metadata KEK (derived, aes256-gcm96)" \
    'R[0]["derived"] is True and R[0]["type"]=="aes256-gcm96"' mode=vault role=payment-svc 'ops:=[{"op":"keyinfo"}]'
  vcase AT12-19 AT-12 vault payment-svc "database/creds/report-svc" shop "$PA" 403 "$DENY" "payment-svc xin credential DB của report-svc" "" \
    mode=vault role=payment-svc 'ops:=[{"op":"creds","role":"report-svc"}]'
  # quyền tối thiểu ở PostgreSQL (user động kế thừa nhóm payment_rw / order_rw)
  vcase AT12-20 AT-12 db payment-svc "shop.payments (DELETE)" shop "$PA" 403 42501 "payment-svc xóa bản ghi thanh toán" "" \
    mode=db role=payment-svc "sql:=[\"DELETE FROM shop.payments WHERE payment_id = 'p-0000000000000000'\"]"
  vcase AT12-21 AT-12 db payment-svc "shop.payments (UPDATE tenant)" shop "$PA" 403 42501 "payment-svc đổi tenant của bản ghi (chỉ được UPDATE wdek/kek_version/rewrapped_at)" "" \
    mode=db role=payment-svc "sql:=[\"UPDATE shop.payments SET tenant = tenant WHERE payment_id = 'p-0000000000000000'\"]"
  vcase AT12-22 AT-12 db payment-svc "shop.orders (SELECT)" shop "$PA" 403 42501 "payment-svc đọc bảng đơn hàng" "" \
    mode=db role=payment-svc 'sql:=["SELECT * FROM shop.orders LIMIT 1"]'
  vcase AT12-23 AT-12 db order-svc "shop.payments (SELECT)" shop "$OR" 403 42501 "order-svc đọc bảng thanh toán" "" \
    mode=db role=order-svc 'sql:=["SELECT * FROM shop.payments LIMIT 1"]'
  vcase AT12-24 AT-12 db order-svc "CREATE TABLE shop.x" shop "$OR" 403 42501 "order-svc tạo bảng (DDL)" "" \
    mode=db role=order-svc 'sql:=["CREATE TABLE shop.gd5_x (i int)"]'
  unset W
}

# ============================================================== AT-12b
cmd_tamper() {
  init; tokens
  usertoken G5-T05 bob "openid orders:create payments:create payments:read" "Token bob (t-beta) có payments:read"; local TBR=$TOKEN
  local P=() i
  for i in 1 2 3 4 5; do
    order "AT12b-0$i" "" user:alice "$TA" "{\"item\":\"tamper-$i\",\"amount\":$((1000*i)),\"route\":\"direct\"}" 201 "Thanh toán mẫu $i cho thử sửa DB"
    P+=("$(pay_of)")
  done
  local IN; IN="'${P[0]}','${P[1]}','${P[2]}','${P[3]}','${P[4]}'"
  pgq <<SQL >/dev/null
DROP TABLE IF EXISTS public.gd5_tamper;
CREATE TABLE public.gd5_tamper AS SELECT payment_id, tenant, nonce, ct, wdek FROM shop.payments WHERE payment_id IN ($IN);
SQL
  sqlcase AT12b-10 AT-12 "postgres (superuser)" "shop.payments ${P[0]}.ct" "Lật 1 bit trong ciphertext" 'res["updated"]==1' <<SQL
WITH u AS (UPDATE shop.payments SET ct = set_byte(ct, 0, get_byte(ct, 0) # 1) WHERE payment_id = '${P[0]}' RETURNING 1)
SELECT json_build_object('updated', (SELECT count(*) FROM u));
SQL
  payread AT12b-11 AT-12 alice "$TAR" "${P[0]}" 500 dek_aead_auth_failed "Đọc bản ghi bị lật bit → thẻ GCM sai, không trả dữ liệu"
  sqlcase AT12b-20 AT-12 "postgres (superuser)" "shop.payments ${P[1]} ⇄ ${P[2]} (nonce, ct)" "Hoán đổi (nonce, ct) giữa 2 bản ghi cùng tenant" 'res["updated"]==2' <<SQL
WITH a AS (SELECT * FROM public.gd5_tamper),
u AS (UPDATE shop.payments p SET nonce = b.nonce, ct = b.ct FROM a b
      WHERE (p.payment_id = '${P[1]}' AND b.payment_id = '${P[2]}') OR (p.payment_id = '${P[2]}' AND b.payment_id = '${P[1]}') RETURNING 1)
SELECT json_build_object('updated', (SELECT count(*) FROM u));
SQL
  payread AT12b-21 AT-12 alice "$TAR" "${P[1]}" 500 dek_aead_auth_failed "Ciphertext của bản ghi khác (AAD = payment_id khác, DEK khác) → mở thất bại"
  sqlcase AT12b-30 AT-12 "postgres (superuser)" "shop.payments ${P[3]}.wdek ← ${P[2]}" "Chép wDEK của bản ghi khác sang" 'res["updated"]==1' <<SQL
WITH u AS (UPDATE shop.payments SET wdek = (SELECT wdek FROM public.gd5_tamper WHERE payment_id = '${P[2]}') WHERE payment_id = '${P[3]}' RETURNING 1)
SELECT json_build_object('updated', (SELECT count(*) FROM u));
SQL
  payread AT12b-31 AT-12 alice "$TAR" "${P[3]}" 500 vault_cipher_auth_failed "wDEK của bản ghi khác: Transit unwrap với context của bản ghi này → từ chối"
  sqlcase AT12b-40 AT-12 "postgres (superuser)" "shop.payments ${P[4]}.tenant ← t-beta" "Chuyển bản ghi sang tenant khác" 'res["updated"]==1' <<SQL
WITH u AS (UPDATE shop.payments SET tenant = 't-beta' WHERE payment_id = '${P[4]}' RETURNING 1)
SELECT json_build_object('updated', (SELECT count(*) FROM u));
SQL
  payread AT12b-41 AT-12 alice "$TAR" "${P[4]}" 403 tenant_mismatch "alice đọc bản ghi đã bị chuyển tenant → PEP chặn (owner_tenant t-beta)"
  payread AT12b-42 AT-12 bob "$TBR" "${P[4]}" 500 vault_cipher_auth_failed "bob (t-beta) đọc bản ghi bị chuyển sang tenant mình → context sai, không giải được"
  sqlcase AT12b-50 "" "postgres (superuser)" "shop.payments (khôi phục)" "Khôi phục 5 bản ghi về giá trị gốc" 'res["restored"]==5' <<SQL
WITH u AS (UPDATE shop.payments p SET tenant = b.tenant, nonce = b.nonce, ct = b.ct, wdek = b.wdek
           FROM public.gd5_tamper b WHERE p.payment_id = b.payment_id RETURNING 1)
SELECT json_build_object('restored', (SELECT count(*) FROM u));
SQL
  pgq <<<'DROP TABLE IF EXISTS public.gd5_tamper;' >/dev/null
  for i in 0 1 3 4; do
    payread "AT12b-5$((i+1))" "" alice "$TAR" "${P[$i]}" 200 "" "Sau khôi phục: đọc lại được" "b['amount']==$((1000*(i+1)))"
  done
}

# ============================================================== credential DB động
ROLES_SQL="SELECT json_build_object('now', now(),
  'dynamic', (SELECT json_agg(x ORDER BY x.rolname) FROM (SELECT r.rolname, r.rolvaliduntil, r.rolcanlogin, r.rolsuper,
      r.rolcreaterole, r.rolcreatedb, (SELECT string_agg(g.rolname, ',') FROM pg_auth_members m JOIN pg_roles g ON g.oid = m.roleid
      WHERE m.member = r.oid) AS member_of, (SELECT count(*) FROM pg_stat_activity a WHERE a.usename = r.rolname) AS sessions
      FROM pg_roles r WHERE r.rolname LIKE 'v-%') x),
  'expired_not_dropped', (SELECT count(*) FROM pg_roles WHERE rolname LIKE 'v-%' AND rolvaliduntil < now()),
  'static_login_roles', (SELECT json_agg(rolname ORDER BY rolname) FROM pg_roles WHERE rolcanlogin AND rolname NOT LIKE 'v-%'));"
DYN_OK='all(x["rolvaliduntil"] and not x["rolsuper"] and not x["rolcreaterole"] and x["member_of"] in ("payment_rw","order_rw","report_ro") for x in res["dynamic"])'

cmd_dbcreds_pre() {
  init; tokens
  echo "$ROLES_SQL" | sqlcase DB-01 "" "postgres (superuser)" pg_roles \
    "User DB động: mỗi service một nhóm quyền, có VALID UNTIL, không superuser/createrole" "$DYN_OK"
  order DB-02 "" user:alice "$TA" '{"item":"lease-before","amount":5000,"route":"direct"}' 201 "Thanh toán trước khi thu hồi lease payment-svc"
  printf '%s\n' "$LAST" | field body.payment.db_user > "$S/db-user-before"
  echo "# payment-svc db_user trước: $(cat "$S/db-user-before")" >&2
}
cmd_dbcreds_post() {
  init; tokens
  local U1; U1=$(cat "$S/db-user-before" 2>/dev/null)
  echo "$ROLES_SQL" | sqlcase DB-03 "" "postgres (superuser)" pg_roles "Sau vault lease revoke -prefix database/creds/payment-svc: user cũ đã bị DROP" \
    "\"$U1\" and all(x['rolname']!='$U1' for x in res['dynamic'] or [])"
  order DB-04 "" user:alice "$TA" '{"item":"lease-after","amount":6000,"route":"direct"}' 201 \
    "Thanh toán sau khi thu hồi: payment-svc xin credential mới (retry một lần), không cần khởi động lại" \
    "b['payment']['db_user'].startswith('v-payment-svc-') and b['payment']['db_user']!='$U1'"
  echo "$ROLES_SQL" | sqlcase DB-05 "" "postgres (superuser)" pg_roles "Không còn user động quá hạn chưa xóa (lease hết hạn → Vault DROP ROLE)" \
    "res['expired_not_dropped']==0 and $DYN_OK"
}

# ============================================================== xoay KEK
PAY_STATE_SQL="SELECT payment_id||'|'||kek_version||'|'||encode(sha256(ct),'hex')||'|'||md5(wdek) FROM shop.payments ORDER BY payment_id;"
keyinfo_case() {  # ID DESC CHECK
  vcase "$1" "" vault payment-svc "transit/keys/payments-kek" shop "$PA" 200 "" "$2" "$3" mode=vault role=payment-svc 'ops:=[{"op":"keyinfo"}]'
}
cmd_rotate_pre() {
  init; tokens
  keyinfo_case ROT-01 "Trước xoay: phiên bản KEK" 'R[0]["latest_version"]>=1'
  local V; V=$(printf '%s' "$LAST" | field results.0.latest_version); echo "$V" > "$S/kek-before"
  order ROT-02 "" user:alice "$TA" '{"item":"before-rotate","amount":424242,"route":"direct"}' 201 "Thanh toán bọc bằng KEK v$V (trước xoay)" \
    "b['payment']['storage']['kek_version']==$V"
  pay_of > "$S/rot-old-pid"
  printf "SELECT payment_id||'|'||tenant||'|'||wdek FROM shop.payments WHERE payment_id='%s';\n" "$(cat "$S/rot-old-pid")" | pgq | tail -1 > "$S/rot-old-row"
  echo "$PAY_STATE_SQL" | pgq > "$S/pre.tsv"
  echo "$ROWS_SQL" | sqlcase ROT-03 "" "postgres (superuser)" shop.payments "Trạng thái trước xoay (số bản ghi theo kek_version; sha256(ct) lưu ở ~/gd5-state/pre.tsv)" \
    "res['plaintext_hits']==0"
}
cmd_rotate_mid() {
  init; tokens
  local V0 V OLD; V0=$(cat "$S/kek-before"); OLD=$(cat "$S/rot-old-pid")
  keyinfo_case ROT-11 "Sau vault write -f transit/keys/payments-kek/rotate" "R[0]['latest_version']==$V0+1 and R[0]['min_decryption_version']<=$V0"
  V=$((V0+1))
  order ROT-12 "" user:alice "$TA" '{"item":"after-rotate","amount":515151,"route":"direct"}' 201 "Thanh toán mới bọc bằng KEK v$V" \
    "b['payment']['storage']['kek_version']==$V"
  payread ROT-13 "" alice "$TAR" "$OLD" 200 "" "Bản ghi cũ (v$V0) vẫn đọc được trước rewrap" "b['amount']==424242 and b['storage']['kek_version']==$V0"
  # Job rewrap: cùng image (digest) + SA + nhãn của payment-svc → cùng SVID/role Vault/user DB động payment-svc
  local JOB="payment-svc-rewrap-$(date -u +%H%M%S)"
  cat <<EOF | kubectl apply -f - >/dev/null
apiVersion: batch/v1
kind: Job
metadata: {name: $JOB, namespace: shop, labels: {app.kubernetes.io/part-of: nt2205, nt2205.lab/job: kek-rewrap}}
spec:
  backoffLimit: 0
  ttlSecondsAfterFinished: 3600
  template:
    metadata:
      labels: {app.kubernetes.io/name: payment-svc, app.kubernetes.io/part-of: nt2205, nt2205.lab/job: kek-rewrap}
    spec:
      restartPolicy: Never
      serviceAccountName: payment-svc
      automountServiceAccountToken: false
      nodeSelector: {nt2205.lab/role: app}
      securityContext: {runAsNonRoot: true, runAsUser: 10001, runAsGroup: 10001, seccompProfile: {type: RuntimeDefault}}
      containers:
        - name: app
          image: $(img payment-svc)
          imagePullPolicy: IfNotPresent
          command: ["python", "/app/app.py", "rewrap"]
          env:
            - {name: SPIFFE_ENDPOINT_SOCKET, value: "unix:///spiffe-workload-api/spire-agent.sock"}
            - {name: NT2205_REGISTRY, value: /etc/nt2205/registry.yaml}
            - {name: POD_NAME, valueFrom: {fieldRef: {fieldPath: metadata.name}}}
            - {name: POD_NAMESPACE, valueFrom: {fieldRef: {fieldPath: metadata.namespace}}}
            - {name: NODE_NAME, valueFrom: {fieldRef: {fieldPath: spec.nodeName}}}
          resources: {requests: {cpu: 20m, memory: 64Mi}, limits: {memory: 256Mi}}
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
          volumeMounts:
            - {name: spiffe-workload-api, mountPath: /spiffe-workload-api, readOnly: true}
            - {name: registry, mountPath: /etc/nt2205, readOnly: true}
      volumes:
        - {name: spiffe-workload-api, csi: {driver: csi.spiffe.io, readOnly: true}}
        - {name: registry, configMap: {name: nt2205-registry}}
EOF
  echo "$JOB" > "$S/rewrap-job"
  local st=""
  for _ in $(seq 90); do
    st=$(kubectl -n shop get job "$JOB" -o jsonpath='{.status.succeeded}{"/"}{.status.failed}')
    [[ "$st" == 1/* || "$st" == */1 ]] && break; sleep 2
  done
  kubectl -n shop logs "job/$JOB" -c app --tail=-1 > "$S/rewrap-job.log" 2>&1
  python3 - "$S/rewrap-job.log" "$st" "$JOB" <<'PY' | emit "$(meta ROT-14 "" H envelope "Job $JOB (SA payment-svc)" "transit/rewrap/payments-kek + UPDATE shop.payments" 200 "" "Rewrap mọi wDEK cũ lên KEK mới (ciphertext dữ liệu không đổi, DEK không lộ ra ngoài Transit)")" \
    'b["done"]["failed"]==0 and b["done"]["rewrapped"]>=1 and b["login"]["decision"]=="allow"'
import json, sys
ev = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8") if l.startswith("{")]
done = next((e for e in ev if e.get("event") == "kek_rewrap_done"), None)
login = next((e for e in ev if e.get("event") == "vault_login"), {})
idok = next((e for e in ev if e.get("event") == "identity_ok"), {})
ku = [e for e in ev if e.get("event") == "key_use" and e.get("op") == "rewrap"]
st = sys.argv[2]
print(json.dumps({"status": 200 if st.startswith("1/") and done else 500, "job": sys.argv[3], "job_status": st,
                  "body": {"done": done and {k: done.get(k) for k in ("latest_version", "rewrapped", "failed")},
                           "login": {k: login.get(k) for k in ("decision", "role", "policies", "ttl_s")},
                           "spiffe_id": idok.get("spiffe_id"), "audit_boot_id": idok.get("audit_boot_id"),
                           "key_use_rewrap": len(ku),
                           "key_use_sample": [{k: e.get(k) for k in ("payment_id", "from_version", "key_version", "decision")} for e in ku[:3]],
                           "events": sorted({e.get("event") for e in ev})}}))
PY
  echo "$PAY_STATE_SQL" | pgq > "$S/post.tsv"
  L ctdiff "$S/pre.tsv" "$S/post.tsv" | emit "$(meta ROT-15 "" H db "postgres (superuser)" shop.payments 200 "" "So sánh trước/sau rewrap: sha256(ct) giữ nguyên, wDEK đổi, mọi bản ghi lên v$V")" \
    "res['ct_changed']==[] and res['rewrapped']==res['rewrapped_wdek_changed'] and list(res['versions_post'])==['$V']"
  payread ROT-16 "" alice "$TAR" "$OLD" 200 "" "Bản ghi cũ sau rewrap: kek_version $V, rewrapped_at, nội dung không đổi" \
    "b['amount']==424242 and b['storage']['kek_version']==$V and b['storage']['rewrapped_at']"
}
cmd_rotate_post() {
  init; tokens
  local V0 OLD P T W; V0=$(cat "$S/kek-before"); OLD=$(cat "$S/rot-old-pid")
  IFS='|' read -r P T W < "$S/rot-old-row"; export W
  keyinfo_case ROT-21 "Sau retire: min_decryption_version = latest" "R[0]['min_decryption_version']==R[0]['latest_version']==$V0+1"
  vcase ROT-22 "" vault payment-svc "transit/decrypt/payments-kek (wDEK v$V0 cũ)" shop "$PA" 400 "disallowed|too old|version" \
    "wDEK cũ (bản sao lưu trước rewrap) không còn giải được kể cả bởi payment-svc — v$V0 đã bị loại" "" \
    mode=vault role=payment-svc wdek=env:W tenant="$T" payment_id="$P" 'ops:=[{"op":"decrypt"}]'
  payread ROT-23 "" alice "$TAR" "$OLD" 200 "" "Bản ghi (đã rewrap) vẫn đọc được" "b['amount']==424242"
  order ROT-24 "" user:alice "$TA" '{"item":"after-retire","amount":616161,"route":"direct"}' 201 "Thanh toán mới sau retire" \
    "b['payment']['storage']['kek_version']==$V0+1"
  # khôi phục wDEK cũ vào bản ghi (như phục hồi DB từ backup trước xoay) → không đọc được nữa
  local CUR; CUR=$(printf "SELECT wdek FROM shop.payments WHERE payment_id='%s';\n" "$OLD" | pgq | tail -1)
  sqlcase ROT-25 "" "postgres (superuser)" "shop.payments $OLD.wdek ← bản v$V0" "Phục hồi wDEK từ backup trước xoay" 'res["updated"]==1' <<SQL
WITH u AS (UPDATE shop.payments SET wdek = '$W', kek_version = $V0 WHERE payment_id = '$OLD' RETURNING 1)
SELECT json_build_object('updated', (SELECT count(*) FROM u));
SQL
  payread ROT-26 "" alice "$TAR" "$OLD" 500 vault_key_version_disallowed "Backup trước xoay không giải được sau retire (min_decryption_version)"
  pgq <<<"UPDATE shop.payments SET wdek = '$CUR', kek_version = $((V0+1)) WHERE payment_id = '$OLD';" >/dev/null
  payread ROT-27 "" alice "$TAR" "$OLD" 200 "" "Khôi phục wDEK hiện hành → đọc lại được" "b['amount']==424242"
  unset W
}

# ============================================================== kiểm kê secret trong cluster
cmd_secrets() {
  OR=$(svc_pod shop order-svc); wake_payment   # payment-svc (Knative) có thể đang 0 pod
  for ns in shop edge security data p0; do
    kubectl get ns "$ns" >/dev/null 2>&1 || continue
    kubectl -n "$ns" get pods -l '!nt2205.lab/test' -o json > "$S/inv-pods.json"   # bỏ pod thử/đo (GĐ6)
    # chỉ metadata Secret (tên, kiểu, tên khóa) — bỏ giá trị ngay trên cp-01
    kubectl -n "$ns" get secrets -o json | python3 -c 'import json,sys; d=json.load(sys.stdin); print(json.dumps({"items":[{"metadata":{"name":x["metadata"]["name"]},"type":x["type"],"data":{k:"" for k in (x.get("data") or {})}} for x in d["items"]]}))' > "$S/inv-secrets.json"
    python3 - "$ns" "$S/inv-pods.json" "$S/inv-secrets.json" <<'PY'
import json, re, sys
ns = sys.argv[1]
pods = json.load(open(sys.argv[2])); secs = json.load(open(sys.argv[3]))
SUS = re.compile(r"(PASS|SECRET|TOKEN|KEY|DATABASE_URL|DSN|CREDENTIAL)", re.I)
out = []
for p in pods["items"]:
    if p["status"].get("phase") != "Running":
        continue
    spec = p["spec"]; app = p["metadata"].get("labels", {}).get("app.kubernetes.io/name") or p["metadata"]["name"]
    vols = {v["name"]: v for v in spec.get("volumes", [])}
    for c in spec.get("containers", []):
        envs = []
        for e in c.get("env", []) or []:
            src = e.get("valueFrom", {})
            kind = "secretKeyRef" if "secretKeyRef" in src else "configMapKeyRef" if "configMapKeyRef" in src else \
                   "fieldRef" if "fieldRef" in src else "literal"
            if kind == "secretKeyRef" or (kind == "literal" and SUS.search(e["name"])):
                envs.append({"name": e["name"], "from": kind,
                             "secret": src.get("secretKeyRef", {}).get("name")})
        env_from = [x.get("secretRef", {}).get("name") for x in c.get("envFrom", []) or [] if "secretRef" in x]
        mounts = []
        for m in c.get("volumeMounts", []) or []:
            v = vols.get(m["name"], {})
            if "secret" in v:
                mounts.append({"mount": m["mountPath"], "secret": v["secret"]["secretName"]})
            elif "projected" in v and any("secret" in s for s in v["projected"].get("sources", [])):
                mounts.append({"mount": m["mountPath"], "projected_secret": True})
        out.append({"pod": p["metadata"]["name"], "app": app, "container": c["name"],
                    "sa_token_automount": spec.get("automountServiceAccountToken", True),
                    "secret_env": envs, "secret_envFrom": env_from, "secret_mounts": mounts})
print(json.dumps({"namespace": ns, "pods": out,
                  "secrets": [{"name": x["metadata"]["name"], "type": x["type"], "keys": sorted((x.get("data") or {}).keys())}
                              for x in secs["items"]]}, ensure_ascii=False))
PY
  done
  rm -f "$S/inv-pods.json" "$S/inv-secrets.json"
}

case "${1:-}" in
  verify|keys|tamper|secrets) "cmd_$1" ;;
  dbcreds-pre) cmd_dbcreds_pre ;;
  dbcreds-post) cmd_dbcreds_post ;;
  rotate-pre) cmd_rotate_pre ;;
  rotate-mid) cmd_rotate_mid ;;
  rotate-post) cmd_rotate_post ;;
  logs)
    for x in shop:order-svc shop:report-svc edge:gateway security:sts; do
      kubectl -n "${x%%:*}" logs -l "app.kubernetes.io/name=${x#*:}" -c app --since-time="$2" --tail=-1 --max-log-requests=10 --prefix=false 2>/dev/null
    done
    kubectl -n shop logs -l serving.knative.dev/service=payment-svc -c app --since-time="$2" --tail=-1 --max-log-requests=10 2>/dev/null
    [[ "${3:-}" == rewrap && -f "$S/rewrap-job.log" ]] && cat "$S/rewrap-job.log" ;;   # Job đã xong: log giữ ở ~/gd5-state
  vaultlogs) kubectl -n security logs vault-0 -c vault --since-time="$2" --tail=-1 2>/dev/null | grep '^{"' ;;
  *) sed -n '2,15p' "$0"; exit 2 ;;
esac
