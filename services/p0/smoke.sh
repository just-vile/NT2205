#!/usr/bin/env bash
# Baseline P0 — chạy luồng đặt hàng và minh họa điểm yếu (đầu vào so sánh cho GĐ6). Chạy từ laptop.
#   bash services/p0/smoke.sh
# Ghi bằng chứng vào docs/GD1/evidence/p0-smoke-<ts>.txt
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SSH_CFG="$ROOT/infra/ssh_config"
EVID="$ROOT/docs/GD1/evidence"
mkdir -p "$EVID"
out="$EVID/p0-smoke-$(date -u +%Y%m%dT%H%M%SZ).txt"
s() { ssh -F "$SSH_CFG" -o BatchMode=yes -o ConnectTimeout=15 -o ConnectionAttempts=3 cp-01 "$@"; }

# Gọi HTTP từ bên trong một pod có sẵn (python của image P0), in "HTTP <code> <body>".
call_from() { # ns deploy method url [json] [api_key_mode: shared|none]
  local ns=$1 dep=$2 method=$3 url=$4 body=${5:-} key=${6:-shared}
  s "kubectl -n $ns exec -i deploy/$dep -- python -" <<EOF
import os, json, urllib.request, urllib.error
h = {"content-type": "application/json"}
if "$key" == "shared": h["x-api-key"] = os.environ.get("API_KEY", "")
req = urllib.request.Request("$url", method="$method", headers=h, data=(b'''$body''' or None))
try:
    r = urllib.request.urlopen(req, timeout=15); print("HTTP", r.status, r.read().decode()[:300])
except urllib.error.HTTPError as e:
    print("HTTP", e.code, e.read().decode()[:300])
EOF
}

# Pod "rogue" (kẻ tấn công trong cụm): busybox wget/nc thuần, KHÔNG có Secret p0-env.
rogue() { s "kubectl -n rogue exec attacker -- $(printf '%q ' "$@")" 2>&1; }

{
  echo "# GĐ1 — Baseline P0 smoke test — $(date -u +%FT%TZ)"
  s 'kubectl -n p0 get pods -o wide --no-headers | awk "{print \$1, \$3, \$6, \$7}"'
  echo
  echo "## 1. Luồng đặt hàng hợp lệ: client → order-svc → payment-svc → PostgreSQL"
  r="$(call_from p0 order-svc POST http://order-svc.p0.svc:8080/orders '{"customer":"alice","item":"book","amount":42.5,"card_number":"4111111111111111"}' none)"
  echo "POST /orders → $r"
  oid="$(sed -n 's/.*"order_id":"\([^"]*\)".*/\1/p' <<<"$r")"
  pid="$(sed -n 's/.*"payment_id":"\([^"]*\)".*/\1/p' <<<"$r")"
  echo "GET /orders/$oid → $(call_from p0 order-svc GET "http://order-svc.p0.svc:8080/orders/$oid" '' none)"
  echo "GET /report (report-svc) → $(call_from p0 report-svc GET http://report-svc.p0.svc:8080/report '' none)"
  echo
  echo "## 2. payment-svc từ chối khi thiếu API key (cơ chế duy nhất của P0)"
  echo "order-svc gọi POST /payments không có key → $(call_from p0 order-svc POST http://payment-svc.p0.svc:8080/payments "{\"order_id\":\"$oid\",\"amount\":1,\"card_number\":\"4000000000000002\"}" none)"
  echo
  echo "## 3. Điểm yếu W6: report-svc (lẽ ra không có quyền) tạo được payment bằng key dùng chung — so với AT-08"
  echo "report-svc POST /payments → $(call_from p0 report-svc POST http://payment-svc.p0.svc:8080/payments "{\"order_id\":\"$oid\",\"amount\":999,\"card_number\":\"4000000000000002\"}" shared)"
  echo
  echo "## 4. Điểm yếu W1/W2: pod rogue cùng cụm (IP trong 10.42.0.0/16) + API key bị lộ"
  s 'kubectl -n rogue get pod attacker >/dev/null 2>&1 || kubectl apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: attacker, namespace: rogue, labels: {app: attacker}}
spec:
  nodeSelector: {nt2205.lab/role: app}
  securityContext: {runAsNonRoot: true, runAsUser: 65534, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: c
      image: busybox:1.37
      command: [sleep, "86400"]
      securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
EOF
kubectl -n rogue wait --for=condition=Ready pod/attacker --timeout=120s >/dev/null'
  echo "IP của pod rogue: $(s 'kubectl -n rogue get pod attacker -o jsonpath={.status.podIP}')"
  echo "-- không có key → $(rogue wget -q -S -O- --header 'content-type: application/json' --post-data "{\"order_id\":\"$oid\",\"amount\":5,\"card_number\":\"4000000000000002\"}" http://payment-svc.p0.svc:8080/payments 2>&1 | grep -E 'HTTP/|detail' | head -1)"
  # Kẻ tấn công lấy key ở đâu: bất kỳ ai đọc được Secret/env của MỘT pod P0 (ở đây mô phỏng bằng kubectl).
  KEY="$(s 'kubectl -n p0 get secret p0-env -o jsonpath={.data.API_KEY} | base64 -d')"
  echo "-- dùng API key dùng chung bị lộ (${KEY:0:6}…) → $(rogue wget -q -O- --header "x-api-key: $KEY" --header 'content-type: application/json' --post-data "{\"order_id\":\"$oid\",\"amount\":5,\"card_number\":\"4000000000000002\"}" http://payment-svc.p0.svc:8080/payments 2>&1 | head -1)"
  echo "-- đọc lại payment ban đầu (lộ số thẻ plaintext, W5) → $(rogue wget -q -O- --header "x-api-key: $KEY" "http://payment-svc.p0.svc:8080/payments/$pid" 2>&1 | head -1)"
  unset KEY
  echo
  echo "## 5. Bảng payments: caller_ip là 'danh tính' duy nhất P0 ghi lại"
  s 'PW=$(kubectl -n data get secret pg-p0 -o jsonpath={.data.password} | base64 -d); kubectl -n data exec pg-1 -c postgres -- env PGPASSWORD="$PW" psql "host=pg-rw.data.svc dbname=shop_p0 user=p0_app sslmode=require" -c "select left(id::text,8) id, amount, card_number, caller_ip, created_at::time(0) from payments order by created_at desc limit 5"'
  echo "Ánh xạ IP → pod (IP không cho biết service nào gọi):"
  s 'kubectl get pods -A -o wide --no-headers | awk "\$7 ~ /^10\.42\./ && (\$1==\"p0\" || \$1==\"rogue\") {print \"  \"\$7, \$1\"/\"\$2}"'
} 2>&1 | tee "$out"
echo "Bằng chứng: $out"
