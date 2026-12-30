# shellcheck shell=bash
# GĐ8 — hàm rút gọn cho clip demo 5 kịch bản (docs/GD8/huong-dan-quay-clip.md). Chạy TRÊN cp-01: source ~/demo/clip.sh
# Chỉ gói phần rườm rà (kubectl exec, JSON cấu hình); không tự so kết quả. Muốn cho người xem thấy bên trong một hàm:
#   type <tên hàm>
# Nền tảng là ~/demo/env.sh (= khối 0.2 của demo-manual.md: biến ID, pods, wake, token, edge, authn, tk, probe, probe5, jwt).
# Không hàm nào in token, khóa hay mật khẩu.
source ~/demo/env.sh
cd ~/demo || return
HZ=https://payment-svc-mtls.shop.svc:8443/healthz

# ---- Mở đầu: lấy chain X.509-SVID (chứng chỉ công khai) của order-svc → svid.pem, spire-ca.pem, vault-int.pem
getchain() {
  kubectl -n shop exec "$OR" -c app -- python -c 'import urllib.request;print(urllib.request.urlopen("http://127.0.0.1:8080/chain.pem").read().decode())' > chain.pem
  awk '/BEGIN CERT/{n++} n{print > ("c" n ".pem")}' chain.pem
  mv c1.pem svid.pem; mv c2.pem spire-ca.pem; mv c3.pem vault-int.pem; ls svid.pem spire-ca.pem vault-int.pem; }

# ---- KB1: pod rogue gọi listener mTLS
nocert() { kubectl -n rogue exec gd3-attacker -- sh -c 'printf "GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n" | openssl s_client -connect payment-svc-mtls.shop.svc:8443 -quiet 2>&1' 2>/dev/null | grep -v 'verify error' | grep -iE 'errno|alert|error:|HTTP/'; }
fake() { openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj "/O=attacker" \
  -addext "subjectAltName=URI:$1" -keyout fake.key -out fake.crt 2>/dev/null; openssl x509 -in fake.crt -noout -issuer -ext subjectAltName; }
mtls_fake() { kubectl -n rogue exec -i gd3-attacker -- bash -c 'read -r -d "" P; printf "GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n" | openssl s_client -connect payment-svc-mtls.shop.svc:8443 -quiet -cert <(echo "$P") -key <(echo "$P") 2>&1' < <(cat fake.crt fake.key) 2>/dev/null | grep -iE 'errno|alert|HTTP/'; }

# ---- KB2: sign1 = order-svc ký MỘT request mới (chữ ký chỉ sống 60 s nên ký ngay trước mỗi lần gửi);
#           send  = kẻ ở vị trí proxy gửi request (JSON trên stdin) qua Kourier, đường HTTP sau khi TLS bị cắt
sign1() { tk shop "$OR" sign --target https://payment-svc.shop.svc/payments --aud "$PAYMENT" \
  --json '{"order_id":"o-demo","amount":1000,"currency":"VND"}' -H x-user:alice; }
send() { local r h a=(); r=$(cat); while IFS= read -r h; do a+=(-H "$h"); done < <(jq -r '.headers|to_entries[]|"\(.key): \(.value)"' <<<"$r")
  curl -s -X "$(jq -r .method <<<"$r")" "${a[@]}" -H 'Host: payment-svc.shop.svc.cluster.local' \
    --data-binary "$(jq -r .body <<<"$r")" "http://$KOURIER$(jq -r .path <<<"$r")" -w '  HTTP %{http_code}\n'; }
redigest() { local r d; r=$(cat); d="sha-256=:$(jq -j .body <<<"$r" | openssl dgst -sha256 -binary | base64):"
  jq -c --arg d "$d" '.headers["content-digest"]=$d' <<<"$r"; }
steal() { kubectl -n rogue exec -i gd3-attacker -- env REQS="$(base64 -w0)" \
  python - httpsig http://payment-svc.shop.svc.cluster.local/payments "victim-cert-own-key#0=https://payment-svc.shop.svc" \
  < ~/gd8/attack.py 2>/dev/null | jq -c '{status, reason, note}'; }

# ---- KB3: xchg <audience> <scope> = order-svc đổi token alice ($TK) ở sts (RFC 8693); hdr = header của JWT
xchg() { probe shop "$OR" "$(jq -nc --arg tk "$TK" --arg aud "$1" --arg sc "$2" --arg sts "$STS" \
  '{mode:"exchange", url:"https://sts.security.svc:8443/token", expect:$sts, subject_token:$tk, audience:$aud, scope:$sc}')"; }
hdr() { python3 -c 'import sys,base64;p=sys.stdin.read().strip().split(".")[0];print(base64.urlsafe_b64decode(p+"="*(-len(p)%4)).decode())'; }
pay() { tk shop "$1" call "$PAY" --expect "$PAYMENT" --method POST --json '{"order_id":"o-demo","amount":1}' -H "authorization: Bearer $2" \
  | jq -c '{caller: .local_spiffe_id, status, body}'; }
order() { edge https://gateway.edge.svc:9443/orders -H "authorization: Bearer $TK" -H 'content-type: application/json' \
  -d '{"item":"demo-book","amount":120000,"route":"direct"}' \
  | jq '{order_id, user, received_from, delegation, payment_status, storage: .payment.storage, db_user: .payment.db_user}'; }

# ---- KB4: Q = SQL bằng quyền quản trị DB (xem dữ liệu lưu thật); pick = chọn thanh toán mới nhất của t-alpha làm mục tiêu
Q() { kubectl -n data exec pg-1 -c postgres -- psql -X -d shop -c "$1"; }
pick() { IFS='|' read -r P T W < <(kubectl -n data exec pg-1 -c postgres -- psql -X -At -d shop \
    -c "SELECT payment_id||'|'||tenant||'|'||wdek FROM shop.payments WHERE tenant='t-alpha' ORDER BY created_at DESC LIMIT 1")
  echo "payment=$P tenant=$T wdek=${W:0:20}…"; }
# unwrap <ns> <pod> <role Vault> [SPIFFE ID muốn mạo danh]: đăng nhập Vault bằng JWT-SVID của pod (hoặc JWT tự ký) rồi xin giải bọc DEK
unwrap() { probe5 "$1" "$2" "$(jq -nc --arg r "$(cat "$CA")" --arg w "$W" --arg t "$T" --arg p "$P" --arg role "$3" --arg f "${4:-}" \
    '{mode:"vault", root_pem:$r, wdek:$w, tenant:$t, payment_id:$p, role:$role, ops:[{op:"decrypt"}]} + (if $f=="" then {} else {forge:$f} end)')" \
  | jq '{caller: .login.presenter, role: .login.role, login: .login.status, login_error: .login.error, policies: .login.policies,
         decrypt: (if (.results|length)>0 then (.results[0]|{status, error, plaintext_bytes}) else null end)} | del(..|nulls)'; }
# dbas <pod> <role> <SQL>...: xin user DB động từ Vault bằng JWT-SVID của pod rồi chạy SQL
dbas() { local p=$1 role=$2; shift 2
  probe5 shop "$p" "$(jq -nc --arg r "$(cat "$CA")" --arg role "$role" '{mode:"db", root_pem:$r, role:$role, sql:$ARGS.positional}' --args "$@")" \
  | jq '{db_user: .creds.username, lease_s: .creds.lease_duration, tls: .db.ssl, results: [.results[]|{sql, ok, sqlstate, error, rows}|del(..|nulls)]}'; }
# secrets_of <tham số kubectl get pod>: Secret Kubernetes mà từng pod tham chiếu
secrets_of() { kubectl get pod "$@" -o json | jq -r '.items[] | "\(.metadata.namespace)\t\(.metadata.name[0:28])\tenv=\([.spec.containers[] | (.env[]? | select(.valueFrom.secretKeyRef) | .valueFrom.secretKeyRef.name), (.envFrom[]? | .secretRef.name // empty)])\tvolume=\([.spec.volumes[]? | .secret.secretName // empty])"'; }

# ---- KB5
svid() { kubectl -n shop exec "$(PA)" -c app -- python -c 'import urllib.request;print(urllib.request.urlopen("http://127.0.0.1:8080/svid").read().decode())' | jq -c '{serial: .serial[0:12], ttl_s, not_after}'; }
entry() { kubectl -n spire-server exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server entry show \
  -spiffeID "$1" -socketPath /tmp/spire-server/private/api.sock; }
watch_mtls() { while true; do printf '%s ' "$(date +%T)"; tk shop "$OR" call "$HZ" --expect "$PAYMENT" \
  | jq -c '{status, server_serial: (.server_serial // "" | .[0:12]), error: ((.error // "")[0:90])}'; sleep 1; done; }
# keepalive: giữ payment-svc (Knative) không về 0 pod trong lúc giảng. Dừng: kill %1
keepalive() { ( while true; do curl -s -m 5 -o /dev/null -H 'Host: payment-svc.shop.svc.cluster.local' "http://$KOURIER/healthz"; sleep 3; done ) & }
