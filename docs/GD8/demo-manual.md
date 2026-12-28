# GĐ8 — Demo bằng lệnh trực tiếp (không dùng `make gd8-*`)

Tài liệu này liệt kê từng lệnh `kubectl`/`openssl`/`curl`/`jq`/`psql`/`vault` cho mỗi cảnh, theo đúng nội dung của [demo-script.md](demo-script.md).
Kết quả mong đợi ghi theo lần chạy thử ngày 17/12/2026 trên cụm thật.

Một số bước buộc phải chạy *trong pod* bằng `kubectl exec`. Đó là các bước cần khóa riêng của SVID, mà khóa này không bao giờ rời pod: ký RFC 9421, mTLS bằng SVID, lấy JWT-SVID cho Vault hay sts. Các bước này gọi `python -m trustkit.cli` (có sẵn trong image) hoặc probe của bộ kiểm thử GĐ4/GĐ5 (`~/gd8/probe*.py`, đưa vào pod qua stdin).

Thứ tự chạy: **0 → 1 … 8 → 10 → 9 → 11**.

---

## 0. Chuẩn bị

### 0.1 Trên laptop (Git Bash, thư mục `code/`)
```bash
make lab-up                 # bật 3 EC2 (nếu IP mạng đổi: make lab-ip)
make unseal                 # Vault: 3/5 mảnh Shamir → Sealed false
# chờ 1–2 phút: SPIRE Server chỉ chạy lại sau khi Vault unseal, rồi service mới lấy được SVID
make gd8-grafana            # (tùy chọn) terminal B: http://localhost:3000
ssh -F infra/ssh_config cp-01
```

### 0.2 Trên cp-01: biến và hàm dùng chung (dán một lần cho mỗi terminal)
```bash
mkdir -p ~/demo && cd ~/demo
export ORDER=spiffe://nt2205.lab/ns/shop/sa/order-svc
export PAYMENT=spiffe://nt2205.lab/ns/shop/sa/payment-svc
export REPORT=spiffe://nt2205.lab/ns/shop/sa/report-svc
export STS=spiffe://nt2205.lab/ns/security/sa/sts
export PAY=https://payment-svc-mtls.shop.svc:8443/payments
export CA=~/gd8/root-ca.crt
pods() {
  OR=$(kubectl -n shop get pod -l app.kubernetes.io/name=order-svc  -o jsonpath='{.items[0].metadata.name}')
  RE=$(kubectl -n shop get pod -l app.kubernetes.io/name=report-svc -o jsonpath='{.items[0].metadata.name}')
  GW=$(kubectl -n edge get pod -l app.kubernetes.io/name=gateway    -o jsonpath='{.items[0].metadata.name}')
  echo "OR=$OR RE=$RE GW=$GW PA=$(PA)"; }
PA() { kubectl -n shop get pod -l serving.knative.dev/service=payment-svc --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}'; }
KC=$(kubectl -n security get svc keycloak-keycloakx-http -o jsonpath='{.spec.clusterIP}')
GWIP=$(kubectl -n edge get svc gateway -o jsonpath='{.spec.clusterIP}')
KOURIER=$(kubectl -n knative-serving get svc kourier-internal -o jsonpath='{.spec.clusterIP}')
LOKI=$(kubectl -n observability get svc loki -o jsonpath='{.spec.clusterIP}')
# đánh thức payment-svc (Knative scale-to-zero) — chạy trước các cảnh gọi payment-svc
wake() { curl -s -m 60 -o /dev/null -w 'payment-svc: HTTP %{http_code} sau %{time_total}s\n' -H 'Host: payment-svc.shop.svc.cluster.local' http://$KOURIER/healthz; }
# giải mã payload JWT (không kiểm chữ ký — chỉ để xem claim)
jwt() { python3 -c 'import sys,json,base64;p=sys.stdin.read().strip().split(".")[1];print(json.dumps(json.loads(base64.urlsafe_b64decode(p+"="*(-len(p)%4))),indent=1,ensure_ascii=False))'; }
# token Keycloak (ROPC, client shop-cli) — mật khẩu đọc từ Secret, không in ra
token() { local pw; pw=$(kubectl -n security get secret keycloak-users -o jsonpath="{.data.$1}" | base64 -d)
  curl -s --cacert $CA --resolve keycloak-keycloakx-http.security.svc:8443:$KC \
    https://keycloak-keycloakx-http.security.svc:8443/realms/nt2205/protocol/openid-connect/token \
    -d grant_type=password -d client_id=shop-cli -d username=$1 --data-urlencode "password=$pw" \
    --data-urlencode "scope=$2" | jq -r .access_token; }
# HTTPS tới gateway (cổng biên 9443, TLS 1.3, Root CA nt2205); mã HTTP in ra stderr
edge() { curl -s --cacert $CA --resolve gateway.edge.svc:9443:$GWIP -w '%{stderr}HTTP %{http_code}\n' "$@"; }
# lý do từ chối phía server (sự kiện authn mới nhất của payment-svc)
authn() { sleep 1; kubectl -n shop logs $(PA) -c app --since=${1:-20s} | grep '"event": "authn"' | tail -1 | jq -c '{decision,reason,transport_peer}'; }
# trustkit CLI trong pod, dùng SVID của chính pod đó
tk() { kubectl -n "$1" exec "$2" -c app -- python -m trustkit.cli "${@:3}" 2>/dev/null; }
# probe GĐ4 (token exchange) / GĐ5 (Vault, DB): dòng 1 = cấu hình JSON, phần còn lại = mã; tất cả qua stdin
BOOT='import sys;CFG_LINE=sys.stdin.readline();exec(compile(sys.stdin.read(),"probe.py","exec"))'
probe()  { { echo "$3"; cat ~/gd8/probe.py;  } | kubectl -n $1 exec -i $2 -c app -- python -c "$BOOT" 2>/dev/null | grep '^{' | tail -1; }
probe5() { { echo "$3"; cat ~/gd8/probe5.py; } | kubectl -n $1 exec -i $2 -c app -- python -c "$BOOT" 2>/dev/null | grep '^{' | tail -1; }
pods; wake
```

### 0.3 Kiểm nhanh trước khi bắt đầu
```bash
kubectl get nodes                                                         # 3 Ready
kubectl -n security exec vault-0 -c vault -- vault status | grep Sealed   # false
kubectl -n spire-system get pod                                           # 2–3 agent 1/1
kubectl get clusterspiffeid                                               # 6 mục
kubectl get clusterspiffeid payment-svc -o jsonpath='{.spec.ttl}'; echo   # rỗng (không còn TTL diễn tập)
kubectl -n shop get pod,ksvc; kubectl -n edge get pod; kubectl -n security get pod
kubectl -n rogue get pod                                                  # attacker (P0) + gd3-attacker
tk shop $OR whoami | jq -c '{spiffe_id, serial, not_after}'               # order-svc đã có SVID
```
Nếu thiếu pod `gd3-attacker` hoặc `edge/gd4-user`, chạy `make gd8-preflight` một lần trên laptop: lệnh này tạo lại hai pod.

---

## Cảnh 1 — Chuỗi tin cậy Root offline → Vault → SPIRE → SVID

```bash
# chain mà order-svc nhận từ Workload API (leaf + CA SPIRE + Intermediate Vault)
kubectl -n shop exec $OR -c app -- python -c 'import urllib.request;print(urllib.request.urlopen("http://127.0.0.1:8080/chain.pem").read().decode())' > chain.pem
grep -c 'BEGIN CERTIFICATE' chain.pem                                           # 3
awk '/BEGIN CERT/{n++} {print > ("c" n ".pem")}' chain.pem
mv c1.pem svid.pem; mv c2.pem spire-ca.pem; mv c3.pem vault-int.pem

# từng tầng: subject, issuer, hạn, ràng buộc, đường cong
for f in $CA vault-int.pem spire-ca.pem svid.pem; do echo "== $f"
  openssl x509 -in $f -noout -subject -issuer -dates -ext basicConstraints,nameConstraints,subjectAltName
  openssl x509 -in $f -noout -text | grep -E 'Public-Key|NIST CURVE'; done

openssl verify -x509_strict -CAfile $CA -untrusted vault-int.pem -untrusted spire-ca.pem svid.pem   # svid.pem: OK
openssl verify -x509_strict -CAfile $CA -untrusted spire-ca.pem svid.pem                            # error 20 (thiếu Intermediate)

# danh tính gắn với selector của platform, không gắn IP
kubectl get clusterspiffeid payment-svc -o jsonpath='{.spec}' | jq '{spiffeIDTemplate, workloadSelectorTemplates}'
kubectl -n spire-server exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server entry show \
  -spiffeID $ORDER -socketPath /tmp/spire-server/private/api.sock
```
Những điểm cần chỉ:
- Root CA: P-384, hạn 10 năm.
- Intermediate: `pathlen:1`, `Name Constraints: URI:nt2205.lab`.
- CA SPIRE: `pathlen:0`, TTL 24 giờ.
- SVID: `CA:FALSE`, `URI:spiffe://nt2205.lab/ns/shop/sa/order-svc`, TTL 1 giờ.
- Selector của payment-svc gồm `k8s:ns`, `k8s:sa` và `k8s:container-image:…@sha256:…`.

## Cảnh 2 — Service ≠ Instance ≠ Host

```bash
kubectl -n shop scale deploy/order-svc --replicas=3
time kubectl -n shop rollout status deploy/order-svc                  # ~3,5–5 s
kubectl -n shop get pod -l app.kubernetes.io/name=order-svc -o wide   # 3 IP khác nhau
for p in $(kubectl -n shop get pod -l app.kubernetes.io/name=order-svc -o name); do
  echo "$p  IP=$(kubectl -n shop get $p -o jsonpath='{.status.podIP}')"
  kubectl -n shop exec $p -c app -- python -m trustkit.cli whoami 2>/dev/null | jq -c '{spiffe_id, serial, not_after}'
done                                                                  # cùng SPIFFE ID, serial khác nhau
kubectl -n shop scale deploy/order-svc --replicas=1
kubectl -n shop rollout status deploy/order-svc
pods                                                                  # cập nhật lại $OR (pod cũ có thể đã bị xóa)

# payment-svc (Knative): nếu đang 0 pod thì request đầu tiên gồm cả cold start và cấp SVID
kubectl -n shop get pod -l serving.knative.dev/service=payment-svc
curl -s -m 60 -o svid.json -w 'HTTP %{http_code} sau %{time_total}s\n' -H 'Host: payment-svc.shop.svc.cluster.local' http://$KOURIER/svid
jq -c '{pod, spiffe_id, serial, ttl_s}' svid.json
kubectl -n shop logs $(PA) -c app | grep -m1 '"event": "svid_issued"' | jq -c '{ts, attempts, svid_fetch_ms, proc_to_svid_ms}'
```
Muốn chắc chắn thấy cold start thì chờ `kubectl -n shop get pod -l serving.knative.dev/service=payment-svc` báo không còn pod nào (vài phút không có lưu lượng) rồi mới chạy lệnh `curl`.

## Cảnh 3 — AT-01: tin theo IP và tin theo danh tính

```bash
# P0: tạo một đơn hàng hợp lệ, lấy API key dùng chung từ env của MỘT pod P0, rồi pod rogue gọi thẳng payment-svc
OID=$(kubectl -n rogue exec attacker -- wget -qO- --header 'content-type: application/json' \
  --post-data '{"customer":"alice","item":"book","amount":10,"card_number":"4111111111111111"}' \
  http://order-svc.p0.svc:8080/orders | jq -r .order_id); echo $OID
P0KEY=$(kubectl -n p0 exec deploy/report-svc -- printenv API_KEY)
kubectl -n rogue exec attacker -- wget -S -O- --header "x-api-key: $P0KEY" --header 'content-type: application/json' \
  --post-data "{\"order_id\":\"$OID\",\"amount\":5,\"card_number\":\"4000000000000002\"}" \
  http://payment-svc.p0.svc:8080/payments 2>&1 | grep -E 'HTTP/|payment_id'        # 201 Created
kubectl -n p0 logs deploy/payment-svc --tail=1                                     # chỉ có caller_ip

# Kiến trúc mới: cùng loại pod rogue, không có SVID
wake
kubectl -n rogue exec gd3-attacker -- sh -c 'printf "GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n" | openssl s_client -connect payment-svc-mtls.shop.svc:8443 -quiet 2>&1' | grep -iE 'errno|alert|error:'
authn                                                     # {"decision":"deny","reason":"no_client_certificate"}

# Chứng chỉ tự ký mang đúng SPIFFE ID của order-svc (khóa + chứng chỉ đưa vào pod qua stdin)
fake() { openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj "/O=attacker" \
  -addext "subjectAltName=URI:$1" -keyout fake.key -out fake.crt 2>/dev/null; openssl x509 -in fake.crt -noout -ext subjectAltName; }
mtls_fake() { kubectl -n rogue exec -i gd3-attacker -- bash -c 'read -r -d "" P; printf "GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n" | openssl s_client -connect payment-svc-mtls.shop.svc:8443 -quiet -cert <(echo "$P") -key <(echo "$P") 2>&1' < <(cat fake.crt fake.key) | grep -iE 'errno|alert|HTTP/'; }
fake $ORDER; mtls_fake; authn                              # reason: chain_untrusted
```
Phía client chỉ thấy server cắt kết nối (`errno=104`). Lý do thật nằm ở log `authn` của payment-svc, và log này không có trường IP nào.

## Cảnh 4 — Kiểm đúng SPIFFE ID, không chỉ kiểm CA

```bash
# AT-04: report-svc dùng SVID HỢP LỆ của chính nó gọi POST /payments
tk shop $RE call $PAY --expect $PAYMENT --method POST --json '{"order_id":"o-at04","amount":1}' \
  | jq -c '{local_spiffe_id, server_spiffe_id, status, body}'     # 403 caller_not_permitted, policy_version 1.0.0

# order-svc đòi đúng ID payment-svc nhưng bị trỏ sang gateway → client tự cắt
tk shop $OR call https://gateway.edge.svc:8443/payments --expect $PAYMENT | jq -r .error   # spiffe_id_not_allowed …/edge/sa/gateway

# AT-03: trust domain lạ
fake spiffe://evil.lab/ns/shop/sa/order-svc; mtls_fake; authn    # chain_untrusted

# Hạ cấp xuống TLS 1.2
kubectl -n rogue exec gd3-attacker -- sh -c 'openssl s_client -connect payment-svc-mtls.shop.svc:8443 -tls1_2 </dev/null 2>&1' | grep -iE 'error:|Protocol'
authn                                                             # tls_version_rejected
```

## Cảnh 5 — Phát lại / sửa request qua proxy (RFC 9421 + JWT-SVID)

```bash
wake
# order-svc ký 6 request (khóa riêng SVID chỉ dùng được trong pod) → kẻ ở vị trí proxy "bắt được"
tk shop $OR sign --target https://payment-svc.shop.svc/payments --aud $PAYMENT --count 6 \
  --json '{"order_id":"o-demo","amount":1000,"currency":"VND"}' -H x-user:alice > signed.jsonl
sed -n 1p signed.jsonl | jq '{method, path, body, signer, headers: (.headers | with_entries(.value |= (if length>70 then .[0:60]+"…" else . end)))}'
sed -n 1p signed.jsonl | jq -r '.headers["signature-input"]'     # thành phần được ký, created/expires, nonce, alg

# gửi một request đã bắt được qua Kourier (đường có proxy cắt TLS)
send() { local r a=(); r=$(cat); while IFS= read -r h; do a+=(-H "$h"); done < <(jq -r '.headers|to_entries[]|"\(.key): \(.value)"' <<<"$r")
  curl -s -X "$(jq -r .method <<<"$r")" "${a[@]}" -H 'Host: payment-svc.shop.svc.cluster.local' \
    --data-binary "$(jq -r .body <<<"$r")" "http://$KOURIER$(jq -r .path <<<"$r")" -w '  HTTP %{http_code}\n'; }

sed -n 1p signed.jsonl | send                                                  # 403 token_required (chữ ký hợp lệ; thiếu token ủy quyền)
sed -n 1p signed.jsonl | send                                                  # AT-06 phát lại: 401 nonce_replay
sed -n 2p signed.jsonl | jq -c '.body|=sub("1000";"999000")' | send            # AT-07 sửa body: 401 content_digest_mismatch
sed -n 3p signed.jsonl | jq -c '.body|=sub("1000";"999000")' > t.json         # AT-07 sửa body + tính lại digest
D="sha-256=:$(jq -j .body t.json | openssl dgst -sha256 -binary | base64):"
jq -c --arg d "$D" '.headers["content-digest"]=$d' t.json | send               # 401 signature_invalid
sed -n 4p signed.jsonl | jq -c '.headers["x-user"]="mallory"' | send          # 401 signature_invalid
sed -n 5p signed.jsonl | jq -c '.headers|=del(.signature,.["signature-input"])' | send   # chỉ còn JWT-SVID (bearer): 401 signature_missing

# pod rogue giữ JWT-SVID + chứng chỉ của order-svc nhưng ký lại bằng khóa của chính nó (công cụ tấn công GĐ3)
kubectl -n rogue exec -i gd3-attacker -- env REQS="$(sed -n 6p signed.jsonl | base64 -w0)" \
  python - httpsig http://payment-svc.shop.svc.cluster.local/payments "victim-cert-own-key#0=https://payment-svc.shop.svc" \
  < ~/gd8/attack.py 2>/dev/null | jq -c '{status, reason}'                    # 401 signature_invalid
```
Không chiếu nguyên `signed.jsonl` lên màn hình vì file có JWT-SVID còn hạn (khoảng 60 s). Lệnh `jq` ở trên đã cắt ngắn header.

## Cảnh 6 — Xác thực ≠ phân quyền; OPA ngừng → fail-closed

```bash
wake
# AT-08: mTLS thành công nhưng không có quyền
tk shop $RE call $PAY --expect $PAYMENT --method POST --json '{"order_id":"o-at08","amount":1}' | jq -c '{local_spiffe_id, status, body}'
tk edge $GW call $PAY --expect $PAYMENT --method POST --json '{"order_id":"o-at08","amount":1}' | jq -c '{local_spiffe_id, status, body}'
kubectl -n shop logs $(PA) -c app --since=60s | grep '"event": "authz"' | tail -2 \
  | jq -c '{decision, reason, caller, action, policy_version, pdp_ms}'

# AT-09: tắt OPA rồi gửi luồng hợp lệ của alice
TK=$(token alice "openid orders:create payments:create")
kubectl -n security scale deploy/opa-opa-kube-mgmt --replicas=0
kubectl -n security wait --for=delete pod -l app=opa-opa-kube-mgmt --timeout=120s
edge https://gateway.edge.svc:9443/orders -H "authorization: Bearer $TK" -H 'content-type: application/json' \
  -d '{"item":"demo","amount":1,"route":"direct"}'                                # 403 pdp_timeout

# khôi phục OPA (BẮT BUỘC)
kubectl -n security scale deploy/opa-opa-kube-mgmt --replicas=1
kubectl -n security rollout status deploy/opa-opa-kube-mgmt
kubectl -n security get cm nt2205-authz -o jsonpath='{.metadata.annotations.openpolicyagent\.org/kube-mgmt-status}'; echo   # {"status":"ok"}
edge https://gateway.edge.svc:9443/orders -H "authorization: Bearer $TK" -H 'content-type: application/json' \
  -d '{"item":"demo-after","amount":1,"route":"direct"}' | jq -c '{order_id, user, received_from, payment_status}'   # 201
```

## Cảnh 7 — Ủy quyền theo RFC 8693 (sub / act / aud)

```bash
wake
TK=$(token alice "openid orders:create payments:create")          # token sống 300 s
echo "$TK" | jwt | jq '{iss, sub, preferred_username, aud, azp, scope, iat, exp}'

# order-svc đổi token ở sts: subject_token = token alice, actor_token = JWT-SVID của order-svc (mTLS bằng SVID)
xchg() { probe shop ${3:-$OR} "$(jq -nc --arg tk "$TK" --arg aud "$1" --arg sc "$2" --arg sts $STS \
  '{mode:"exchange", url:"https://sts.security.svc:8443/token", expect:$sts, subject_token:$tk, audience:$aud, scope:$sc}')"; }
R=$(xchg $PAYMENT payments:create); DT=$(jq -r ._token <<<"$R")
echo "$DT" | cut -d. -f1 | python3 -c 'import sys,base64;p=sys.stdin.read().strip();print(base64.urlsafe_b64decode(p+"="*(-len(p)%4)).decode())'   # typ nt2205-delegation+jwt
echo "$DT" | jwt | jq '{iss, sub, act, aud, scope, cnf, iat, exp}'  # sub=alice, act.sub=order-svc, aud=payment-svc, TTL 120 s, cnf x5t#S256

# AT-10: chuyển tiếp nguyên token Keycloak
tk shop $OR call $PAY --expect $PAYMENT --method POST --json '{"order_id":"o-at10","amount":1}' -H "authorization: Bearer $TK" | jq -c '{status, body}'
#   → 401 delegation_typ_invalid
# AT-11: xin scope rộng hơn / audience khác / service khác dùng token ủy quyền của order-svc
xchg $PAYMENT "payments:create payments:read" | jq -c '{status, body}'   # 400 scope_exceeds_subject
xchg $REPORT payments:create | jq -c '{status, body}'                    # 400 exchange_target_not_allowed
tk shop $RE call $PAY --expect $PAYMENT --method POST --json '{"order_id":"o-at11","amount":1}' -H "authorization: Bearer $DT" \
  | jq -c '{local_spiffe_id, status, body}'                              # 401 delegation_actor_mismatch

# Luồng dương đầy đủ, gắn trace_id để dùng ở cảnh 10
TRACE=$(openssl rand -hex 16); echo $TRACE > ~/demo/trace
edge https://gateway.edge.svc:9443/orders -H "authorization: Bearer $TK" -H "traceparent: 00-$TRACE-$(openssl rand -hex 8)-01" \
  -H 'content-type: application/json' -d '{"item":"demo-book","amount":120000,"route":"direct"}' \
  | jq '{order_id, user, received_from, delegation, payment_status, storage: .payment.storage}'          # 201, kek_version
```
Token đổi được ở bước exchange gắn với SVID hiện tại của order-svc qua trường `cnf`. Nếu SVID vừa xoay đúng lúc gửi, request sẽ bị từ chối với `delegation_cnf_mismatch`. Đó là hành vi đúng thiết kế: lấy token mới rồi chạy lại.

## Cảnh 8 — Khóa và secret theo SPIFFE ID (AT-12, AT-14)

```bash
wake
Q() { kubectl -n data exec pg-1 -c postgres -- psql -X -d shop -c "$1"; }
Q "SELECT payment_id, tenant, kek_version, encode(substr(ct,1,12),'hex') AS ct, left(wdek,24)||'…' AS wdek FROM shop.payments ORDER BY created_at DESC LIMIT 3"
#   số thẻ: AES-256-GCM (ct), DEK được bọc bằng payments-kek trong Vault Transit (wdek = vault:vN:…)
IFS='|' read -r P T W < <(kubectl -n data exec pg-1 -c postgres -- psql -X -At -d shop \
  -c "SELECT payment_id||'|'||tenant||'|'||wdek FROM shop.payments WHERE tenant='t-alpha' ORDER BY created_at DESC LIMIT 1")
ROOT_PEM=$(cat $CA)
v() { jq -nc --arg r "$ROOT_PEM" --arg w "$W" --arg t "$T" --arg p "$P" "{root_pem:\$r, wdek:\$w, tenant:\$t, payment_id:\$p, ops:[{op:\"decrypt\"}]} + $1"; }

# AT-12: report-svc đăng nhập Vault bằng JWT-SVID của nó rồi xin giải DEK
probe5 shop $RE "$(v '{mode:"vault",role:"report-svc"}')" | jq -c '{login: .login|{role,status,policies}, results}'
#   login 200 (policy report-svc) → decrypt 403 permission denied
# report-svc mượn role payment-svc
probe5 shop $RE "$(v '{mode:"vault",role:"payment-svc"}')" | jq -c '{status, error}'      # 400 invalid subject (sub) claim
# pod rogue tự ký JWT mạo danh payment-svc
probe5 rogue gd3-attacker "$(v "{mode:\"vault\",role:\"payment-svc\",forge:\"$PAYMENT\"}")" | jq -c '{status, error}'   # 400 failed to verify id token signature
# report-svc xin credential DB động rồi đọc bảng payments / view tổng hợp
probe5 shop $RE "$(jq -nc --arg r "$ROOT_PEM" '{root_pem:$r, mode:"db", role:"report-svc",
  sql:["SELECT payment_id, wdek FROM shop.payments LIMIT 1", "SELECT * FROM shop.payments_daily LIMIT 3", "SELECT current_user"]}')" \
  | jq -c '{creds: .creds|{username,lease_duration}, db, results: [.results[]|{sql, ok, sqlstate, rows}]}'
#   payments → 42501 permission denied; payments_daily → ok; user v-report-svc-… lease 900 s, ssl true

# AT-14: Secret Kubernetes mà từng pod tham chiếu (P0 so với 5 service mới)
INV='.items[] | "\(.metadata.namespace)\t\(.metadata.name[0:30])\tenv=\([.spec.containers[] | (.env[]? | select(.valueFrom.secretKeyRef) | .valueFrom.secretKeyRef.name), (.envFrom[]? | .secretRef.name // empty)])\tvolume=\([.spec.volumes[]? | .secret.secretName // empty])"'
kubectl -n p0 get pod -o json | jq -r "$INV"                                                       # env=["p0-env"] ×3
kubectl get pod -A -l 'app.kubernetes.io/name in (order-svc,report-svc,gateway,sts)' -o json | jq -r "$INV"
kubectl -n shop get pod -l serving.knative.dev/service=payment-svc -o json | jq -r "$INV"         # 0 secret (ngoại lệ: gateway-edge-tls)
```

## Cảnh 10 — Truy vết theo trace_id và kiểm chuỗi băm audit

```bash
TRACE=$(cat ~/demo/trace)
curl -sG http://$LOKI:3100/loki/api/v1/query_range \
  --data-urlencode "query={namespace=~\"shop|edge|security\", container=\"app\"} |= \"$TRACE\"" \
  --data-urlencode "start=$(date -u -d '-30 min' +%s)000000000" --data-urlencode limit=100 \
 | jq -r '.data.result[].values[][1]' \
 | jq -sr 'sort_by(.ts)[] | "\(.ts[11:23])  \(.service)\t\(.event)\t\(.decision // "")\t\(.reason // "")\t\(.key_name // "") \(.key_version // "")\t\(.db_user // "")\tseq=\(.seq)"'
#   14 sự kiện: gateway → order-svc (authn/authz/token_exchange) → sts (delegation, sts-signing) → payment-svc (key_use payments-kek, payment_created, db_user)

# Chuỗi băm: h_i = SHA-256(h_{i-1} ‖ JCS(bản ghi i)); hash của bản ghi i-1 = prev_hash của bản ghi i
kubectl -n shop logs $(PA) -c app | grep '^{' | grep '"event": "payment_created"' | tail -1 > rec.json
kubectl -n shop logs $(PA) -c app | grep '^{' | jq -c --argjson s $(jq .seq rec.json) \
  'select(.seq>=$s-1 and .seq<=$s+1) | {seq, event, prev_hash: .prev_hash[0:16], hash: .hash[0:16]}'
CHK='import sys,json; from trustkit.audit import link
for l in sys.stdin:
    r=json.loads(l); h=r.pop("hash"); print(r["seq"], r["event"], "khớp" if link(r["prev_hash"], r)==h else "LỆCH hash")'
kubectl -n shop exec -i $(PA) -c app -- python -c "$CHK" < rec.json                                  # khớp
jq -c '.db_user="attacker"' rec.json | kubectl -n shop exec -i $(PA) -c app -- python -c "$CHK"     # LỆCH hash
# điểm neo: hash đầu chuỗi được ký Ed25519 bằng Vault Transit (audit-anchor-payment-svc)
kubectl -n shop logs $(PA) -c app | grep '"event": "audit_anchor"' | tail -1 \
  | jq -c '{anchor_seq, anchor_hash: .anchor_hash[0:16], records_covered, key_name, key_version, signature: .signature[0:24]}'
```
Muốn kiểm toàn bộ chuỗi trên Loki (chữ ký điểm neo, thử sửa/xóa/chèn/cắt đuôi) thì chạy trên laptop: `AUDIT_SINCE=$(date -u -d '-60 min' +%FT%TZ) bash scripts/gd5.sh audit`.

## Cảnh 9 — Thu hồi danh tính (AT-13) và xoay KEK

Thời gian của cảnh này nằm ở hai chỗ chờ: chờ xoay ở ½ TTL (khoảng 60 s) và chờ SVID hết hạn (≤ 120 s). Trình bày cảnh 11 trong lúc chờ.

**Terminal B (cp-01, đã dán khối 0.2): giữ payment-svc sống và gọi mTLS mỗi giây**
```bash
( while true; do curl -s -m 5 -o /dev/null -H 'Host: payment-svc.shop.svc.cluster.local' http://$KOURIER/healthz; sleep 3; done ) &
while true; do printf '%s ' $(date +%T); tk shop $OR call https://payment-svc-mtls.shop.svc:8443/healthz --expect $PAYMENT \
  | jq -c '{status, server_serial, error: ((.error // "")[0:90])}'; sleep 1; done
```

**Terminal A**
```bash
svid() { kubectl -n shop exec $(PA) -c app -- python -c 'import urllib.request;print(urllib.request.urlopen("http://127.0.0.1:8080/svid").read().decode())' | jq -c '{serial, ttl_s, not_after}'; }
svid                                                                    # ttl_s 3610 (1 giờ)
# 1. TTL diễn tập 2 phút → Agent cấp SVID mới cho pod đang chạy (khoảng 5–8 s), không restart
date +%T; kubectl patch clusterspiffeid payment-svc --type=merge -p '{"spec":{"ttl":"2m"}}'
while sleep 2; do printf '%s ' $(date +%T); svid; done
#   Ctrl+C khi ttl_s = 130 (sau khoảng 5–8 s). Chạy lại vòng này để thấy serial đổi: Khoảng 60–70 s sau, serial đổi (xoay ở ~0,5 TTL); terminal B vẫn 200, server_serial đổi
kubectl -n shop logs $(PA) -c app --since=5m | grep '"event": "svid_rotated"' | tail -1 | jq -c '{ts, rotation_frac_ttl, rotation_after_nb_s}'

# 2. THU HỒI: xóa ClusterSPIFFEID → controller xóa entry → Agent không cấp SVID mới
svid                                                                    # ghi lại not_after = hạn chót
date +%T; kubectl delete clusterspiffeid payment-svc
kubectl -n spire-server exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server entry show \
  -spiffeID $PAYMENT -socketPath /tmp/spire-server/private/api.sock      # Found 0 entries
#   terminal B: 200 cho tới not_after, sau đó "certificate verify failed: certificate has expired" (khoảng 118 s, ≤ TTL 120 s)

# 3. KHÔI PHỤC (BẮT BUỘC)
date +%T; kubectl apply -f ~/gd6/cluster-spiffe-ids.yaml               # terminal B trở lại 200 sau khoảng 4 s, serial mới
kubectl get clusterspiffeid payment-svc -o jsonpath='{.spec.ttl}'; echo   # rỗng
```
Dừng terminal B bằng Ctrl+C, rồi gõ `kill %1` để dừng vòng keepalive.

Lần chạy thử: thu hồi lúc 07:28:04 → bị từ chối lúc 07:30:02 (118 s); xoay ở 0,54 TTL với 0 lỗi; phục hồi lúc 07:30:07.

**Xoay KEK `payments-kek`**

Lệnh `vault` cần root token. Không ai giữ root token thường trực; `vault/vault.sh root-shell` tạo một root token tạm từ 3 mảnh Shamir trên laptop và thu hồi nó ngay khi khối lệnh chạy xong.
```bash
# laptop (Git Bash, thư mục code/)
bash vault/vault.sh kek-status                         # latest = min_decryption = vN
bash vault/vault.sh root-shell <<'EOF'
vault write -f transit/keys/payments-kek/rotate
vault read transit/keys/payments-kek | grep -E 'latest_version|min_(de|en)cryption_version'
EOF
#   latest_version vN+1, min_decryption_version vẫn vN (bản ghi cũ vẫn giải được)
```
```bash
# cp-01: thanh toán mới dùng vN+1, bản ghi cũ vẫn ở vN
Q() { kubectl -n data exec pg-1 -c postgres -- psql -X -d shop -c "$1"; }
TK=$(token alice "openid orders:create payments:create")
edge https://gateway.edge.svc:9443/orders -H "authorization: Bearer $TK" -H 'content-type: application/json' \
  -d '{"item":"after-rotate","amount":515151,"route":"direct"}' | jq -c '.payment.storage'      # kek_version N+1
Q "SELECT kek_version, count(*) FROM shop.payments GROUP BY 1 ORDER BY 1"

# Job rewrap: cùng image (digest) + SA + nhãn của payment-svc → cùng SPIFFE ID, cùng quyền Vault/DB
JOB=payment-svc-rewrap-$(date +%H%M%S); IMG=$(awk '$1=="payment-svc"{print $2}' ~/gd8/images.lock)
cat <<YAML | kubectl apply -f -
apiVersion: batch/v1
kind: Job
metadata: {name: $JOB, namespace: shop, labels: {nt2205.lab/job: kek-rewrap}}
spec:
  backoffLimit: 0
  ttlSecondsAfterFinished: 3600
  template:
    metadata: {labels: {app.kubernetes.io/name: payment-svc, app.kubernetes.io/part-of: nt2205, nt2205.lab/job: kek-rewrap}}
    spec:
      restartPolicy: Never
      serviceAccountName: payment-svc
      automountServiceAccountToken: false
      nodeSelector: {nt2205.lab/role: app}
      securityContext: {runAsNonRoot: true, runAsUser: 10001, runAsGroup: 10001, seccompProfile: {type: RuntimeDefault}}
      containers:
        - name: app
          image: $IMG
          command: ["python", "/app/app.py", "rewrap"]
          env:
            - {name: SPIFFE_ENDPOINT_SOCKET, value: "unix:///spiffe-workload-api/spire-agent.sock"}
            - {name: NT2205_REGISTRY, value: /etc/nt2205/registry.yaml}
            - {name: POD_NAME, valueFrom: {fieldRef: {fieldPath: metadata.name}}}
            - {name: POD_NAMESPACE, valueFrom: {fieldRef: {fieldPath: metadata.namespace}}}
            - {name: NODE_NAME, valueFrom: {fieldRef: {fieldPath: spec.nodeName}}}
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
          volumeMounts:
            - {name: spiffe-workload-api, mountPath: /spiffe-workload-api, readOnly: true}
            - {name: registry, mountPath: /etc/nt2205, readOnly: true}
      volumes:
        - {name: spiffe-workload-api, csi: {driver: csi.spiffe.io, readOnly: true}}
        - {name: registry, configMap: {name: nt2205-registry}}
YAML
kubectl -n shop wait --for=condition=complete job/$JOB --timeout=180s
kubectl -n shop logs job/$JOB -c app | grep '^{' | jq -c 'select(.event=="identity_ok" or .event=="vault_login" or .event=="kek_rewrap_done")
  | {event, spiffe_id, role, decision, latest_version, rewrapped, failed}'                    # rewrapped = số bản ghi cũ, failed 0
Q "SELECT kek_version, count(*), count(rewrapped_at) AS rewrapped FROM shop.payments GROUP BY 1 ORDER BY 1"   # mọi bản ghi ở vN+1
```
```bash
# laptop: chỉ retire SAU KHI rewrap xong (failed = 0)
bash vault/vault.sh root-shell <<'EOF'
L=$(vault read -field=latest_version transit/keys/payments-kek)
vault write transit/keys/payments-kek/config min_decryption_version=$L min_encryption_version=$L
vault read transit/keys/payments-kek | grep -E 'latest_version|min_(de|en)cryption_version'
EOF
#   latest = min_decryption = min_encryption = N+1 → bản sao lưu wDEK vN không còn giải được
```

## Cảnh 11 — Tổng kết định lượng (không cần cụm)

Chạy trên laptop, trong lúc chờ cảnh 9:
```bash
python scripts/gd8/offline.py summary        # P0 12/15 ca thành công; kiến trúc mới chặn 98/98; truy vết 23/2/1; p50 1,25 → 17,76 ms; PQ +2,3 KB
```
Nguồn số liệu: [docs/GD7/report.md](../GD7/report.md) và [docs/GD7/traceability.csv](../GD7/traceability.csv).

---

## Dọn dẹp sau buổi demo
```bash
# cp-01
kubectl -n shop get deploy order-svc -o jsonpath='{.spec.replicas}'; echo          # 1
kubectl -n security get deploy opa-opa-kube-mgmt -o jsonpath='{.status.readyReplicas}'; echo   # 1
kubectl get clusterspiffeid payment-svc -o jsonpath='{.spec.ttl}'; echo             # rỗng
rm -f ~/demo/fake.key ~/demo/signed.jsonl ~/demo/t.json
exit
# laptop
make gd8-clean          # xóa pod demo rogue/gd3-attacker, edge/gd4-user
make lab-down           # tắt 3 EC2
```

## Khi một bước ra kết quả khác mong đợi
| Hiện tượng | Xử lý |
|---|---|
| `502 bad_gateway` / `ReadTimeout` ở gateway | payment-svc đang cold start (> timeout của gateway). Chạy `wake` rồi gửi lại |
| `tk …` không in gì | Pod chưa có SVID hoặc biến `$OR`/`$RE` trỏ tới pod đã bị xóa → chạy `pods` |
| `kubectl logs $(PA)` báo lỗi | payment-svc đang 0 pod → `wake` |
| Service log `svid_wait` ngay sau `lab-up` | SPIRE chưa sẵn sàng (đợi Vault unseal). Chờ 1–2 phút; service tự lấy SVID |
| `delegation_cnf_mismatch` ở cảnh 7 | SVID order-svc vừa xoay → lấy `TK` mới, exchange lại |
| Lỡ Ctrl+C giữa cảnh 6 / 9 | `kubectl -n security scale deploy/opa-opa-kube-mgmt --replicas=1`; `kubectl apply -f ~/gd6/cluster-spiffe-ids.yaml` và `kubectl patch clusterspiffeid payment-svc --type=json -p '[{"op":"remove","path":"/spec/ttl"}]'` |
| Mất mạng / SSH | `make gd8-offline N=k` chiếu kết quả đã ghi của cảnh k |
