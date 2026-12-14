#!/usr/bin/env bash
# Chạy TRÊN cp-01 (scripts/gd3/checks.sh đẩy thư mục ~/gd3 lên rồi gọi). Mỗi ca kiểm thử in MỘT dòng JSON
# bắt đầu bằng '{' với: id, at, track, layer, attacker, target, expected, rồi kết quả thực tế của công cụ.
#   bash ~/gd3/remote.sh verify      # luồng dương Track C + D, thông số TLS, entry SPIRE, imageID
#   bash ~/gd3/remote.sh negative    # toàn bộ test âm C + D
#   bash ~/gd3/remote.sh logs <since-RFC3339>   # log JSON của 4 service từ mốc thời gian
set -uo pipefail
export KUBECONFIG="${KUBECONFIG:-$HOME/.kube/config}"
D="$HOME/gd3"
TD=nt2205.lab
ORDER=spiffe://$TD/ns/shop/sa/order-svc
PAYMENT=spiffe://$TD/ns/shop/sa/payment-svc
REPORT=spiffe://$TD/ns/shop/sa/report-svc
GATEWAY=spiffe://$TD/ns/edge/sa/gateway
PAY_MTLS=https://payment-svc-mtls.shop.svc:8443/payments
PAY_PROXY=http://payment-svc.shop.svc.cluster.local/payments
PAY_LOGICAL=https://payment-svc.shop.svc
img() { awk -v s="$1" '$1==s{print $2}' "$D/images.lock"; }

pod() { kubectl -n "$1" get pod -l "app.kubernetes.io/name=$2" --no-headers \
          -o custom-columns='N:.metadata.name,D:.metadata.deletionTimestamp,P:.status.phase' \
        | awk '$2=="<none>" && $3=="Running"{print $1; exit}'; }
# meta JSON (id, at, ...) + dòng JSON kết quả → một dòng
emit() { python3 -c 'import json,sys
m=json.loads(sys.argv[1]); lines=[l for l in sys.stdin.read().splitlines() if l.startswith("{")]
r=json.loads(lines[-1]) if lines else {"result":"error","error":"no output"}
print(json.dumps({**m, **{k:v for k,v in r.items() if k not in m}}, ensure_ascii=False))' "$1"; }
meta() { python3 -c 'import json,sys; print(json.dumps(dict(zip(["id","at","track","layer","attacker","target","expected_decision","expected_reason","desc"], sys.argv[1:])), ensure_ascii=False))' "$@"; }
attack() { local ns=$1 p=$2; shift 2; kubectl -n "$ns" exec -i "$p" -c app -- "$@" < "$D/attack.py" 2>/dev/null; }
cli() { local ns=$1 p=$2; shift 2; kubectl -n "$ns" exec "$p" -c app -- python -m trustkit.cli "$@" 2>/dev/null; }

ensure_attacker() {  # pod của kẻ tấn công trong ns rogue: không SVID, không token, dùng image có Python
  kubectl -n rogue get pod gd3-attacker >/dev/null 2>&1 && return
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

mint() {  # SVID thật của order-svc do SPIRE Server ký (TTL ngắn) — giả lập kẻ tấn công giữ SVID cũ
  kubectl -n spire-server exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server x509 mint \
    -spiffeID "$ORDER" -ttl "$1" -socketPath /tmp/spire-server/private/api.sock 2>/dev/null \
    | awk '/^X509-SVID:/{f=1;next} /^Private key:/{f=2;next} /^Root CAs:/{f=0} f'
}

cmd_verify() {
  local GW OR RE PA
  GW=$(pod edge gateway); OR=$(pod shop order-svc); RE=$(pod shop report-svc)
  for r in direct proxy; do
    meta "$([[ $r == direct ]] && echo C-01 || echo D-01)" "" "$([[ $r == direct ]] && echo C || echo D)" \
      "$([[ $r == direct ]] && echo mtls || echo httpsig)" "gateway (caller of order-svc)" "order-svc → payment-svc ($r)" \
      allow ok "Luồng đặt hàng: gateway → order-svc (mTLS) → payment-svc qua route $r" > /tmp/m.json
    cli edge "$GW" call https://order-svc.shop.svc:8443/orders --expect "$ORDER" --method POST \
      --json "{\"item\":\"book\",\"amount\":1999,\"route\":\"$r\"}" -H x-user:alice --trace | emit "$(cat /tmp/m.json)"
  done
  PA=$(kubectl -n shop get pod -l serving.knative.dev/service=payment-svc -o jsonpath='{.items[0].metadata.name}')
  for x in "edge $GW" "shop $OR" "shop $RE" "shop $PA"; do
    set -- $x
    kubectl -n "$1" exec "$2" -c app -- python -c 'import urllib.request;print(urllib.request.urlopen("http://127.0.0.1:8080/svid").read().decode().replace("\n",""))' 2>/dev/null \
      | python3 -c "import json,sys; d=json.load(sys.stdin); d['kind']='svid'; d['image_id']='$(kubectl -n "$1" get pod "$2" -o jsonpath='{.status.containerStatuses[?(@.name=="app")].imageID}')'; print(json.dumps(d))"
  done
}

cmd_negative() {
  local GW OR RE MINT
  GW=$(pod edge gateway); OR=$(pod shop order-svc); RE=$(pod shop report-svc)
  ensure_attacker
  echo "# start $(date -u +%FT%T.%3NZ)" >&2
  # --- SVID thật của order-svc, TTL 30 s (SPIRE lùi notBefore 10 s): đối chứng dương ngay, dùng lại khi đã hết hạn
  MINT="$(mint 30s)"
  [[ -n "$MINT" ]] || echo "mint failed" >&2
  attack rogue gd3-attacker env MINT="$MINT" python - tls "$PAY_MTLS" --pem-env MINT \
    | emit "$(meta C-07 "đối chứng AT-05" C tls "rogue pod + SVID order-svc do SPIRE ký (còn hạn)" payment-svc:8443 allow ok \
        'Đối chứng: cùng chứng chỉ ở C-08 khi còn hạn thì được nhận — lý do từ chối ở C-08 chỉ là hết hạn')"
  # --- Track C: mTLS
  attack shop "$RE" python - tls "$PAY_MTLS" --svid --expect "$PAYMENT" \
    | emit "$(meta C-02 AT-04 C tls "report-svc (SVID hợp lệ của chính nó)" payment-svc:8443 deny spiffe_id_not_allowed \
        'Chain hợp lệ về Root nhưng SPIFFE ID không thuộc allowed_callers của payment-svc')"
  attack shop "$OR" python - tls https://gateway.edge.svc:8443/payments --svid --expect "$PAYMENT" \
    | emit "$(meta C-03 "" C tls "order-svc (client) — server sai danh tính" "gateway:8443 (đóng vai payment-svc)" deny spiffe_id_not_allowed \
        'Client đòi đúng ID payment-svc; đầu kia là gateway (Service/DNS bị trỏ sai) → client cắt trước khi gửi request')"
  attack shop "$RE" python - tls https://order-svc.shop.svc:8443/orders --svid --expect "$ORDER" \
    | emit "$(meta C-11 AT-04 C tls "report-svc (SVID hợp lệ)" order-svc:8443 deny spiffe_id_not_allowed \
        'order-svc chỉ nhận gateway')"
  attack rogue gd3-attacker python - tls "$PAY_MTLS" --no-cert \
    | emit "$(meta C-04 AT-01 C tls "pod rogue, không có SVID" payment-svc:8443 deny no_client_certificate \
        'Cùng subnet/node nhưng không có chứng chỉ client → không qua handshake')"
  attack rogue gd3-attacker python - tls "$PAY_MTLS" --self-signed "$ORDER" \
    | emit "$(meta C-05 AT-03 C tls "pod rogue, CA tự dựng ký ID order-svc" payment-svc:8443 deny chain_untrusted \
        'Đúng định dạng SPIFFE ID nhưng chain không về bundle nt2205.lab')"
  attack rogue gd3-attacker python - tls "$PAY_MTLS" --self-signed spiffe://evil.lab/ns/shop/sa/order-svc \
    | emit "$(meta C-06 "sai trust domain" C tls "pod rogue, CA của evil.lab" payment-svc:8443 deny chain_untrusted \
        'Trust domain khác (spiffe://evil.lab/...) với CA riêng')"
  attack rogue gd3-attacker python - tls "$PAY_MTLS" --tls12 \
    | emit "$(meta C-09 "" C tls "pod rogue, client TLS 1.2" payment-svc:8443 deny tls_version_rejected 'Hạ cấp giao thức')"
  attack rogue gd3-attacker python - tls "$PAY_MTLS" --plain \
    | emit "$(meta C-10 "" C tls "pod rogue, HTTP thường" payment-svc:8443 deny not_tls 'HTTP không TLS vào cổng mTLS')"

  # --- Track D: request đã ký bởi order-svc, bắt được ở proxy
  local B NOX AUD
  B=$(cli shop "$OR" sign --target "$PAY_LOGICAL/payments" --aud "$PAYMENT" --count 12 \
        --json '{"order_id":"o-attack","amount":1000,"currency":"VND"}' -H x-user:alice | base64 -w0)
  NOX=$(cli shop "$OR" sign --target "$PAY_LOGICAL/payments" --aud "$PAYMENT" \
        --json '{"order_id":"o-attack","amount":1000,"currency":"VND"}' | base64 -w0)
  AUD=$(cli shop "$OR" sign --target "$PAY_LOGICAL/payments" --aud "$PAYMENT" --jwt-aud "$REPORT" \
        --json '{"order_id":"o-attack","amount":1000,"currency":"VND"}' -H x-user:alice | base64 -w0)
  G() { attack edge "$GW" env REQS="$1" python - httpsig "$PAY_PROXY" "$2"; }
  G "$B" original#0 | emit "$(meta D-02 "đối chứng" D httpsig "gateway (bị chiếm) chuyển nguyên request" "payment-svc qua Kourier" allow ok \
      'Request đã ký, không sửa: được nhận (chứng minh request bắt được là hợp lệ)')"
  G "$B" replay#0 | emit "$(meta D-03 AT-06 D httpsig "gateway (bị chiếm) phát lại" "payment-svc qua Kourier" deny nonce_replay \
      'Phát lại đúng request D-02 (cùng nonce)')"
  G "$B" tamper-body#1 | emit "$(meta D-04 AT-07 D httpsig "gateway (bị chiếm) sửa body" "payment-svc qua Kourier" deny content_digest_mismatch \
      'amount 1000 → 999000, giữ Content-Digest đã ký')"
  G "$B" tamper-body-digest#2 | emit "$(meta D-05 AT-07 D httpsig "gateway (bị chiếm) sửa body + tính lại digest" "payment-svc qua Kourier" deny signature_invalid \
      'Content-Digest mới không khớp chữ ký')"
  G "$B" tamper-x-user#3 | emit "$(meta D-06 AT-07 D httpsig "gateway (bị chiếm) sửa X-User" "payment-svc qua Kourier" deny signature_invalid \
      'X-User alice → mallory')"
  G "$NOX" inject-x-user#0 | emit "$(meta D-07 AT-07 D httpsig "gateway (bị chiếm) chèn X-User" "payment-svc qua Kourier" deny signature_incomplete \
      'Request ký không có X-User; proxy thêm X-User: mallory (header danh tính không được ký)')"
  G "$B" bearer-only#4 | emit "$(meta D-08 AT-06 D httpsig "gateway (bị chiếm) chỉ dùng JWT-SVID đánh cắp" "payment-svc qua Kourier" deny signature_missing \
      'Bearer token không có chữ ký PoP')"
  G "$B" strip-signature#5 | emit "$(meta D-09 AT-06 D httpsig "gateway (bị chiếm) bỏ chữ ký" "payment-svc qua Kourier" deny signature_missing \
      'Giữ JWT-SVID + chứng chỉ, bỏ Signature/Signature-Input')"
  G "$AUD" original#0 | emit "$(meta D-12 "" D httpsig "order-svc ký đúng nhưng JWT-SVID aud = report-svc" "payment-svc qua Kourier" deny jwt_audience_mismatch \
      'JWT-SVID cấp cho bên nhận khác')"
  attack shop "$RE" env REQS="$B" python - httpsig "$PAY_PROXY" "resign-own-svid#6=$PAY_LOGICAL" \
    | emit "$(meta D-11 AT-06 D httpsig "report-svc: JWT-SVID đánh cắp + ký bằng SVID của chính nó" "payment-svc qua Kourier" deny spiffe_id_not_allowed \
      'Chữ ký hợp lệ nhưng bên ký không thuộc allowed_callers (và sub JWT ≠ ID chứng chỉ)')"
  R() { attack rogue gd3-attacker env REQS="$1" MINT="$MINT" python - httpsig "$PAY_PROXY" "$2"; }
  R "$B" replay#0 | emit "$(meta D-17 AT-06 D httpsig "pod rogue phát lại request đã dùng" "payment-svc qua Kourier" deny nonce_replay \
      'Phát lại D-02 từ pod khác')"
  R "$B" "victim-cert-own-key#7=$PAY_LOGICAL" | emit "$(meta D-10 AT-06 D httpsig "pod rogue: JWT + chứng chỉ của order-svc, khóa khác" "payment-svc qua Kourier" deny signature_invalid \
      'Không có khóa riêng của SVID order-svc')"
  R "$B" "self-signed-sign#8=$ORDER|$PAY_LOGICAL" | emit "$(meta D-14 AT-03 D httpsig "pod rogue: CA tự dựng ký ID order-svc" "payment-svc qua Kourier" deny chain_untrusted \
      'Workload-Certificate không về bundle')"
  R "$B" "self-signed-sign#9=spiffe://evil.lab/ns/shop/sa/order-svc|$PAY_LOGICAL" | emit "$(meta D-15 "sai trust domain" D httpsig "pod rogue: CA của evil.lab" "payment-svc qua Kourier" deny chain_untrusted \
      'Trust domain khác ở lớp ứng dụng')"
  R "$B" unsigned#10 | emit "$(meta D-16 AT-01 D httpsig "pod rogue, request không ký" "payment-svc qua Kourier" deny signature_missing \
      'Đường qua proxy không có danh tính transport; không chữ ký thì không vào')"

  # --- chờ SVID mint ở C-07 hết hạn (notAfter = lúc mint + 30 s)
  local na now
  na=$(printf '%s' "$MINT" | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2)
  now=$(date +%s); [[ -n "$na" ]] && (( $(date -d "$na" +%s) + 3 > now )) && sleep $(( $(date -d "$na" +%s) + 3 - now ))
  attack rogue gd3-attacker env MINT="$MINT" python - tls "$PAY_MTLS" --pem-env MINT \
    | emit "$(meta C-08 AT-05 C tls "pod rogue + SVID order-svc do SPIRE ký, đã hết hạn" payment-svc:8443 deny cert_expired \
        'Cùng chứng chỉ với C-07, sau notAfter')"
  R "$B" "sign-pem#11=MINT|$PAY_LOGICAL" | emit "$(meta D-13 AT-05 D httpsig "pod rogue ký bằng SVID order-svc đã hết hạn" "payment-svc qua Kourier" deny cert_expired \
      'Khóa đúng của chứng chỉ, chứng chỉ hết hạn')"
  # --- request bắt được nhưng chưa từng gửi, phát lại sau cửa sổ 60 s + lệch 30 s
  B2=$(cli shop "$OR" sign --target "$PAY_LOGICAL/payments" --aud "$PAYMENT" \
        --json '{"order_id":"o-attack","amount":1000,"currency":"VND"}' -H x-user:alice | base64 -w0)
  R "$B2" delayed-replay#0 | emit "$(meta D-18 AT-06 D httpsig "pod rogue giữ request chưa gửi, phát sau 95 s" "payment-svc qua Kourier" deny signature_expired \
      'Cửa sổ thời gian chặn cả khi nonce chưa từng thấy (ví dụ replica khác)')"
  kubectl -n rogue delete pod gd3-attacker --wait=false >/dev/null 2>&1
  echo "# end $(date -u +%FT%T.%3NZ)" >&2
}

cmd_at02() {  # AT-02 với image ghim digest: đúng ns + SA + nhãn payment-svc, image khác digest
  local name image
  for spec in "gd3-pay-wrong-image:$(img report-svc)" "gd3-pay-right-image:$(img payment-svc)"; do
    name=${spec%%:*}; image=${spec#*:}
    kubectl -n shop delete pod "$name" --ignore-not-found --wait=true >/dev/null
    cat <<EOF | kubectl apply -f - >/dev/null
apiVersion: v1
kind: Pod
metadata: {name: $name, namespace: shop, labels: {app.kubernetes.io/name: payment-svc, nt2205.lab/test: gd3-negative}}
spec:
  serviceAccountName: payment-svc
  automountServiceAccountToken: false
  restartPolicy: Never
  nodeSelector: {nt2205.lab/role: app}
  securityContext: {runAsNonRoot: true, runAsUser: 10001, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: app
      image: $image
      imagePullPolicy: IfNotPresent
      command: ["python", "-c", "import sys, json\nfrom trustkit.source import WorkloadAPISource\ns=WorkloadAPISource().start()\ntry:\n  v=s.wait(25); print(json.dumps({'result':'svid','spiffe_id':str(v.spiffe_id),'serial':v.serial}))\nexcept Exception as e:\n  print(json.dumps({'result':'no_svid','error':str(e)[:160],'attempts':s.attempts})); sys.exit(2)"]
      # nhãn payment-svc để controller tạo entry (có selector image digest); không bao giờ Ready → không lọt
      # vào endpoint của Service payment-svc-mtls trong lúc test
      readinessProbe: {exec: {command: ["false"]}, periodSeconds: 30}
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      volumeMounts: [{name: spiffe-workload-api, mountPath: /spiffe-workload-api, readOnly: true}]
  volumes: [{name: spiffe-workload-api, csi: {driver: csi.spiffe.io, readOnly: true}}]
EOF
  done
  sleep 2
  for name in gd3-pay-wrong-image gd3-pay-right-image; do
    kubectl -n shop wait --for=jsonpath='{.status.phase}'=Succeeded "pod/$name" --timeout=60s >/dev/null 2>&1 \
      || kubectl -n shop wait --for=jsonpath='{.status.phase}'=Failed "pod/$name" --timeout=60s >/dev/null 2>&1
    local res iid
    res=$(kubectl -n shop logs "$name" -c app 2>/dev/null | grep '^{' | tail -1)
    iid=$(kubectl -n shop get pod "$name" -o jsonpath='{.status.containerStatuses[0].imageID}')
    python3 -c 'import json,sys; r=json.loads(sys.argv[1] or "{}"); r.update(pod=sys.argv[2], image_id=sys.argv[3]); print(json.dumps(r))' "$res" "$name" "$iid"
    kubectl -n shop delete pod "$name" --wait=false >/dev/null
  done
}

cmd_coldwake() {  # đường mTLS trực tiếp khi payment-svc đang ở 0 pod (chờ tối đa 12 phút cho scale-to-zero)
  local GW n
  for _ in $(seq 1 144); do
    n=$(kubectl -n shop get pod -l serving.knative.dev/service=payment-svc --no-headers 2>/dev/null | wc -l)
    [[ $n == 0 ]] && break; sleep 5
  done
  echo "# payment-svc pods trước khi gọi: $n ($(date -u +%FT%TZ))" >&2
  GW=$(pod edge gateway)
  meta C-14 "" C mtls "gateway (caller of order-svc)" "order-svc → payment-svc (direct, 0 pod)" allow ok \
    'payment-svc ở 0 pod: order-svc thất bại kết nối → wake qua Kourier → thử lại kết nối mới qua mTLS' > /tmp/m.json
  cli edge "$GW" call https://order-svc.shop.svc:8443/orders --expect "$ORDER" --method POST \
    --json '{"item":"book","amount":1999,"route":"direct"}' -H x-user:alice --trace | emit "$(cat /tmp/m.json)"
  kubectl -n shop logs -l app.kubernetes.io/name=order-svc -c app --since=3m | grep -E '"event": "(route_wake|route_woken|route_retry|call|call_failed)"' | sed 's/^/# /' >&2
}

case "${1:-}" in
  verify) cmd_verify ;;
  coldwake) cmd_coldwake ;;
  negative) cmd_negative ;;
  at02) cmd_at02 ;;
  logs)
    for x in shop:order-svc shop:report-svc edge:gateway; do
      kubectl -n "${x%%:*}" logs -l "app.kubernetes.io/name=${x#*:}" -c app --since-time="$2" --tail=-1 2>/dev/null
    done
    kubectl -n shop logs -l serving.knative.dev/service=payment-svc -c app --since-time="$2" --tail=-1 2>/dev/null ;;
  *) echo "usage: $0 verify|negative|at02|logs SINCE" >&2; exit 2 ;;
esac
