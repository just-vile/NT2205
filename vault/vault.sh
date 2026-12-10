#!/usr/bin/env bash
# Vault: init, unseal và PKI Intermediate — chạy trên LAPTOP (Git Bash/Linux), nói chuyện với vault-0 qua SSH + kubectl exec.
#
#   bash vault/vault.sh status
#   bash vault/vault.sh init      # operator init Shamir 5/3; 5 mảnh mã hóa riêng từng file trên laptop; root token bị thu hồi ngay
#   bash vault/vault.sh unseal    # make unseal: dùng 3/5 mảnh
#   bash vault/vault.sh pki       # pki_int: CSR trong Vault → Root offline (SoftHSM2, WSL) ký → nạp chain → kiểm tra
#   bash vault/vault.sh root-shell < script.sh   # chạy script vault CLI với root token TẠM (generate-root, thu hồi sau khi chạy)
#   bash vault/vault.sh tls       # GĐ2: chứng chỉ server từ pki_int → Secret vault-tls → listener TLS 1.3 → unseal
#   bash vault/vault.sh spire     # GĐ2: Kubernetes auth + policy spire-upstream (chỉ pki_int/root/sign-intermediate)
#
# Không có root token thường trực: mỗi lần cần quyền root, script tạo token mới bằng generate-root
# (cần 3 mảnh unseal, OTP do Vault sinh) và thu hồi nó ngay sau khi dùng (05-architecture §9 bước 2).
# Mảnh unseal / token chỉ đi qua: file mã hóa trên laptop → bộ nhớ laptop → SSH → stdin của kubectl exec.
# Không bao giờ nằm trong argv, biến môi trường của pod, hay ổ đĩa của EC2.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SSH_CFG="$ROOT/infra/ssh_config"
VDIR="${NT2205_HOME:-$HOME/.nt2205}/vault"
PASSFILE="${NT2205_HOME:-$HOME/.nt2205}/vault-shares.pass"
EVID="$ROOT/docs/GD1/evidence"
OUT="$ROOT/pki/out"
CERTS="$ROOT/pki/certs"

s() { ssh -F "$SSH_CFG" -o BatchMode=yes -o ConnectTimeout=15 -o ConnectionAttempts=3 cp-01 "$@"; }
vexec() { s "kubectl -n security exec -i vault-0 -- $(printf '%q ' "$@")"; }
py() { PYTHONIOENCODING=utf-8 python -c "$@"; }
# openssl của Git for Windows là chương trình Windows: đường dẫn trong "file:..." không được MSYS đổi tự động.
winpath() { if command -v cygpath >/dev/null; then cygpath -m "$1"; else echo "$1"; fi; }

# Mã hóa từng mảnh bằng AES-256-CBC, khóa dẫn xuất PBKDF2-SHA256 600 000 vòng từ passphrase.
# Toàn vẹn của mảnh do chính Vault kiểm (mảnh sai → unseal thất bại).
pass_src() {
  if [[ -n "${NT2205_VAULT_PASS:-}" ]]; then echo "env:NT2205_VAULT_PASS"; else echo "file:$(winpath "$PASSFILE")"; fi
}
enc() { openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -pass "$(pass_src)" -out "$1"; }
dec() { openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -pass "$(pass_src)" -in "$1"; }

status_json() { vexec vault status -format=json 2>/dev/null || true; }
# vault status trả JSON phẳng; vault write bọc kết quả trong "data".
field() { py "import json,sys; d=json.load(sys.stdin); d=d.get('data') or d; print(d$1)"; }

cmd_status() { vexec vault status || true; }

cmd_init() {
  local st; st="$(status_json)"
  if [[ "$(field "['initialized']" <<<"$st")" == "True" ]]; then echo "Vault đã init."; return 0; fi
  mkdir -p "$VDIR"; chmod 700 "$VDIR" 2>/dev/null || true
  if [[ -z "${NT2205_VAULT_PASS:-}" && ! -s "$PASSFILE" ]]; then
    openssl rand -base64 32 > "$PASSFILE"; chmod 600 "$PASSFILE" 2>/dev/null || true
    echo "Đã sinh passphrase mã hóa mảnh unseal: $PASSFILE (chép vào trình quản lý mật khẩu rồi có thể xóa file, dùng NT2205_VAULT_PASS)"
  fi
  # Thử mã hóa/giải mã trước khi init: init chỉ trả mảnh MỘT lần, lỗi lưu mảnh = mất Vault.
  echo probe | enc "$VDIR/.probe.enc" && [[ "$(dec "$VDIR/.probe.enc")" == probe ]] || { echo "Không mã hóa được mảnh — dừng trước khi init" >&2; exit 1; }
  rm -f "$VDIR/.probe.enc"
  local init_json; init_json="$(vexec vault operator init -key-shares=5 -key-threshold=3 -format=json)"
  for i in 1 2 3 4 5; do
    field "['unseal_keys_b64'][$((i-1))]" <<<"$init_json" | enc "$VDIR/unseal-$i.enc"       || { echo "LỖI lưu mảnh $i — in init JSON ra stderr để cứu:" >&2; echo "$init_json" >&2; exit 1; }
  done
  local root; root="$(field "['root_token']" <<<"$init_json")"
  unset init_json
  echo "Đã lưu 5 mảnh (ngưỡng 3) mã hóa riêng: $VDIR/unseal-{1..5}.enc"
  cmd_unseal
  # Thu hồi root token ban đầu: không ai giữ root token thường trực.
  printf '%s\n' "$root" | vexec sh -c 'read -r VAULT_TOKEN; export VAULT_TOKEN; vault token revoke -self'
  unset root
  echo "Root token ban đầu đã bị thu hồi."
  cmd_revoke_roots
}

# Thu hồi mọi token có policy root còn sót (trừ token tạm của chính phiên này, bị thu hồi khi thoát).
cmd_revoke_roots() {
  cmd_root_shell <<'EOS'
self=$(vault token lookup -format=json | sed -n 's/.*"accessor": "\([^"]*\)".*/\1/p' | head -1)
n=0
for a in $(vault list -format=json auth/token/accessors | tr -d '[]" ,' | grep -v '^$'); do
  [ "$a" = "$self" ] && continue
  if vault token lookup -format=json -accessor "$a" | grep -q '"root"'; then vault token revoke -accessor "$a" >/dev/null; n=$((n+1)); fi
done
echo "Đã thu hồi $n root token còn sót (accessor khác $self)."
EOS
}

cmd_unseal() {
  local st; st="$(status_json)"
  [[ -n "$st" ]] || { echo "Không gọi được vault-0 (pod chưa chạy?)"; exit 1; }
  if [[ "$(field "['sealed']" <<<"$st")" == "False" ]]; then echo "Vault đã unseal."; return 0; fi
  for i in 1 2 3; do
    # sys/unseal là endpoint không cần token; key=- đọc mảnh từ stdin.
    dec "$VDIR/unseal-$i.enc" | vexec vault write -format=json sys/unseal key=- \
      | py "import json,sys; d=json.load(sys.stdin); d=d.get('data') or d; print(f'mảnh $i → sealed={d[\"sealed\"]} progress={d[\"progress\"]}/{d[\"t\"]}')"
  done
  vexec vault status | grep -E "Sealed|Total Shares|Threshold|Version"
}

# Tạo root token tạm bằng generate-root (3 mảnh + OTP), in ra stdout.
gen_root() {
  vexec vault operator generate-root -cancel >/dev/null 2>&1 || true
  local att nonce otp enc_tok=""
  att="$(vexec vault write -format=json -f sys/generate-root/attempt)"
  nonce="$(field "['nonce']" <<<"$att")"; otp="$(field "['otp']" <<<"$att")"
  for i in 1 2 3; do
    local r; r="$(dec "$VDIR/unseal-$i.enc" | vexec vault write -format=json sys/generate-root/update key=- "nonce=$nonce")"
    [[ "$(field "['complete']" <<<"$r")" == "True" ]] && enc_tok="$(field "['encoded_token']" <<<"$r")"
  done
  [[ -n "$enc_tok" ]] || { echo "generate-root không hoàn tất" >&2; exit 1; }
  # Giải mã token NGAY TRÊN LAPTOP (token = base64(encoded) XOR otp), để token không xuất hiện trong argv trên cp-01.
  ENC="$enc_tok" OTP="$otp" py "import base64,os; e=os.environ['ENC'].rstrip('='); o=os.environ['OTP'].encode(); t=base64.b64decode(e+'='*(-len(e)%4)); print(bytes(a^b for a,b in zip(t,o)).decode())"
}

# Chạy script (stdin) trong vault-0 với root token tạm; token bị thu hồi khi script kết thúc (kể cả khi lỗi).
cmd_root_shell() {
  # Đọc script TRƯỚC: các lệnh ssh trong gen_root sẽ nuốt stdin nếu để lại.
  local script; script="$(cat)"
  local tok; tok="$(gen_root </dev/null)"
  # Token đi trong chính nội dung script trên stdin (không qua argv/env của lệnh exec).
  { printf 'VAULT_TOKEN=%s; export VAULT_TOKEN\ntrap "vault token revoke -self >/dev/null 2>&1" EXIT\nset -e\n' "$tok"; printf '%s\n' "$script"; } \
    | vexec sh -s
}

extract() { awk -v n="$1" '$0=="-----NT2205 BEGIN " n "-----"{f=1;next} $0=="-----NT2205 END " n "-----"{f=0} f' ; }

cmd_pki() {
  mkdir -p "$OUT" "$CERTS" "$EVID"
  echo "== 1. pki_int: bật engine, sinh CSR Intermediate (khóa EC P-256 sinh và giữ trong Vault, type internal)"
  local res
  res="$(cmd_root_shell <<'EOF'
vault secrets list -format=json | grep -q '"pki_int/"' || vault secrets enable -path=pki_int -description="nt2205.lab Intermediate CA (ky boi Root offline)" pki
vault secrets tune -max-lease-ttl=8760h pki_int
if vault read -field=certificate pki_int/cert/ca 2>/dev/null | grep -q BEGIN && [ "${FORCE:-0}" != 1 ]; then
  echo "-----NT2205 BEGIN STATE-----"; echo "signed"; echo "-----NT2205 END STATE-----"
else
  echo "-----NT2205 BEGIN CSR-----"
  vault write -field=csr pki_int/intermediate/generate/internal \
    common_name="NT2205 Lab Intermediate CA (Vault PKI)" organization="NT2205 Topic 26" country=VN \
    key_type=ec key_bits=256 issuer_name=nt2205-int key_name=nt2205-int-key
  echo; echo "-----NT2205 END CSR-----"
fi
EOF
)"
  if [[ "$(extract STATE <<<"$res")" == signed ]]; then
    echo "pki_int đã có Intermediate đã ký (chạy lại với FORCE=1 trong script để phát hành mới)."
  else
    extract CSR <<<"$res" > "$OUT/vault-int.csr"
    openssl req -in "$OUT/vault-int.csr" -noout -subject
    echo "== 2. Root CA offline (SoftHSM2 trong WSL trên laptop) ký CSR"
    MSYS_NO_PATHCONV=1 wsl -d Ubuntu -e bash pki/root-ca.sh sign "pki/out/vault-int.csr" "pki/certs/vault-intermediate.crt" | tr -d '\0'
    echo "== 3. Nạp chain đã ký vào Vault (Intermediate + Root), cấu hình URL phát hành/CRL"
    { echo 'cat > /tmp/chain.pem <<"PEM"'; cat "$CERTS/vault-intermediate.crt" "$CERTS/root-ca.crt"; echo 'PEM'
      cat <<'EOF'
vault write pki_int/intermediate/set-signed certificate=@/tmp/chain.pem
rm -f /tmp/chain.pem
vault write pki_int/config/urls \
  issuing_certificates="http://vault.security.svc:8200/v1/pki_int/ca" \
  crl_distribution_points="http://vault.security.svc:8200/v1/pki_int/crl"
EOF
    } | cmd_root_shell
  fi

  echo "== 4. Kiểm tra name constraints: Vault cấp 2 chứng chỉ thử (URI trong / ngoài nt2205.lab)"
  res="$(cmd_root_shell <<'EOF'
vault write pki_int/roles/gd1-nc-probe allow_any_name=true require_cn=false allowed_uri_sans="spiffe://*" \
  key_type=ec key_bits=256 max_ttl=5m no_store=true >/dev/null
for td in nt2205.lab evil.lab; do
  echo "-----NT2205 BEGIN LEAF-$td-----"
  vault write -field=certificate pki_int/issue/gd1-nc-probe uri_sans="spiffe://$td/ns/test/sa/probe" ttl=5m 2>&1 || true
  echo; echo "-----NT2205 END LEAF-$td-----"
done
vault delete pki_int/roles/gd1-nc-probe >/dev/null
echo "-----NT2205 BEGIN CHAIN-----"; vault read -field=ca_chain pki_int/cert/ca_chain; echo; echo "-----NT2205 END CHAIN-----"
EOF
)"
  extract LEAF-nt2205.lab <<<"$res" > "$OUT/probe-nt2205.lab.crt"
  extract LEAF-evil.lab <<<"$res" > "$OUT/probe-evil.lab.crt"
  extract CHAIN <<<"$res" > "$OUT/vault-ca-chain.pem"
  # Intermediate do Vault đang dùng (endpoint công khai, không cần token).
  vexec vault read -field=certificate pki_int/cert/ca > "$OUT/vault-int-live.crt"
  cmd_verify
}

cmd_verify() {
  local ts out; ts="$(date -u +%Y%m%dT%H%M%SZ)"; out="$EVID/pki-chain-$ts.txt"
  local R="$CERTS/root-ca.crt" I="$OUT/vault-int-live.crt"
  {
    echo "# GĐ1 — chuỗi Root → Intermediate — $(date -u +%FT%TZ)"
    echo "OpenSSL: $(openssl version)"
    echo; echo "## 1. Root CA (offline, SoftHSM2 trên laptop)"
    openssl x509 -in "$R" -noout -subject -issuer -serial -dates -fingerprint -sha256
    openssl x509 -in "$R" -noout -text | grep -E "Public-Key|ASN1 OID|Signature Algorithm" | sort -u
    openssl x509 -in "$R" -noout -ext basicConstraints,keyUsage
    echo; echo "## 2. Intermediate đang dùng trong Vault (đọc từ pki_int/cert/ca)"
    openssl x509 -in "$I" -noout -subject -issuer -serial -dates -fingerprint -sha256
    openssl x509 -in "$I" -noout -text | grep -E "Public-Key|ASN1 OID|Signature Algorithm" | sort -u
    openssl x509 -in "$I" -noout -ext basicConstraints,keyUsage,nameConstraints,authorityKeyIdentifier,subjectKeyIdentifier
    echo "Khớp bản Root đã ký trong repo (pki/certs/vault-intermediate.crt): $(cmp -s <(openssl x509 -in "$I" -outform DER) <(openssl x509 -in "$CERTS/vault-intermediate.crt" -outform DER) && echo có || echo KHÔNG)"
    echo; echo "## 3. openssl verify Root → Intermediate"
    echo "\$ openssl verify -x509_strict -CAfile pki/certs/root-ca.crt vault-int-live.crt"
    openssl verify -x509_strict -CAfile "$R" "$I"
    echo; echo "## 4. Name constraints (permitted;URI:nt2205.lab) — leaf thử do Vault cấp, TTL 5 phút"
    for td in nt2205.lab evil.lab; do
      local L="$OUT/probe-$td.crt"
      if grep -q BEGIN "$L"; then
        echo "-- leaf URI SAN: $(openssl x509 -in "$L" -noout -ext subjectAltName | tail -1 | sed 's/^ *//')"
        echo "\$ openssl verify -x509_strict -CAfile root-ca.crt -untrusted vault-int-live.crt probe-$td.crt"
        openssl verify -x509_strict -CAfile "$R" -untrusted "$I" "$L" 2>&1 || true
      else
        echo "-- Vault từ chối cấp cho spiffe://$td: $(tr '\n' ' ' < "$L" | cut -c1-300)"
      fi
    done
    echo; echo "## 5. Thử pathlen: Intermediate (pathlen:1) không được ký thêm 2 tầng CA — kiểm ở GĐ2 với CA của SPIRE"
  } 2>&1 | tee "$out"
  echo "Bằng chứng: $out"
}

# GĐ2 — chứng chỉ server cho listener TLS của Vault, do chính pki_int cấp (EC P-256, 90 ngày).
# Khóa riêng đi: Vault → stdout của kubectl exec → bộ nhớ laptop → SSH → stdin của kubectl apply (Secret).
cmd_tls() {
  local res
  res="$(cmd_root_shell <<'EOF'
vault write pki_int/roles/vault-server \
  allowed_domains="vault,vault.security,vault.security.svc,vault.security.svc.cluster.local,vault-0.vault-internal,vault-0.vault-internal.security.svc,vault-0.vault-internal.security.svc.cluster.local" \
  allow_bare_domains=true allow_subdomains=false allow_glob_domains=false allow_localhost=true \
  allow_ip_sans=true allowed_uri_sans="" server_flag=true client_flag=false \
  key_type=ec key_bits=256 max_ttl=2160h no_store=false >/dev/null
vault write -format=json pki_int/issue/vault-server common_name=vault.security.svc \
  alt_names="vault,vault.security,vault.security.svc.cluster.local,vault-0.vault-internal,vault-0.vault-internal.security.svc,localhost" \
  ip_sans=127.0.0.1 ttl=2160h > /tmp/v.json
echo "-----NT2205 BEGIN JSON-----"; cat /tmp/v.json; echo "-----NT2205 END JSON-----"; rm -f /tmp/v.json
EOF
)"
  local js; js="$(extract JSON <<<"$res")"
  [[ -n "$js" ]] || { echo "Không cấp được chứng chỉ server cho Vault" >&2; exit 1; }
  # Secret: tls.crt = leaf + Intermediate, tls.key, ca.crt = Root offline.
  { JS="$js" ROOTCA="$(cat "$CERTS/root-ca.crt")" py "
import json,os,base64
d=json.loads(os.environ['JS'])['data']
b=lambda s: base64.b64encode(s.encode()).decode()
crt=d['certificate'].strip()+'\n'+d['issuing_ca'].strip()+'\n'
print('apiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls\nmetadata: {name: vault-tls, namespace: security, labels: {nt2205.lab/generated: vault-tls}}')
print('data:\n  tls.crt: '+b(crt)+'\n  tls.key: '+b(d['private_key'].strip()+'\n')+'\n  ca.crt: '+b(os.environ['ROOTCA'].strip()+'\n'))
import sys; print('serial '+d['serial_number']+' exp '+str(d['expiration']), file=sys.stderr)
"; } | s 'kubectl apply -f -'
  unset js res
  echo "== helm upgrade vault với overlay TLS, khởi động lại vault-0 (OnDelete) rồi unseal"
  (cd "$ROOT" && tar -czf - platform) | s 'mkdir -p ~/nt2205 && tar -xzf - -C ~/nt2205'
  s 'bash ~/nt2205/platform/deploy.sh vault' | tail -3
  s 'kubectl -n security delete pod vault-0 --wait=true && sleep 5 && kubectl -n security wait --for=jsonpath={.status.phase}=Running pod/vault-0 --timeout=5m'
  for _ in $(seq 1 20); do [[ -n "$(status_json)" ]] && break; sleep 3; done
  cmd_unseal
  echo "== kiểm tra listener: TLS 1.3, chain về Root offline"
  s 'kubectl -n security exec vault-0 -- sh -c "echo | timeout 5 openssl s_client -connect 127.0.0.1:8200 -CAfile /vault/userconfig/vault-tls/ca.crt -tls1_3 2>/dev/null | grep -E \"Protocol|Verify return|subject=|issuer=\" || true"' || true
  vexec vault status | grep -E "Sealed|Version" || true
}

# GĐ2 — cấu hình Vault cho SPIRE UpstreamAuthority: Kubernetes auth + policy chỉ ký CA SPIRE.
cmd_spire() {
  { echo 'cat > /tmp/spire-upstream.hcl <<"HCL"'; cat "$ROOT/vault/policies/spire-upstream.hcl"; echo 'HCL'
    cat <<'EOF'
vault auth list -format=json | grep -q '"kubernetes/"' || vault auth enable -path=kubernetes -description="SA token (TokenReview) - chi SPIRE Server" kubernetes
# Vault chạy trong cụm: dùng SA token + CA của chính pod để gọi TokenReview (ClusterRoleBinding system:auth-delegator).
vault write auth/kubernetes/config kubernetes_host="https://kubernetes.default.svc:443"
vault policy write spire-upstream /tmp/spire-upstream.hcl && rm -f /tmp/spire-upstream.hcl
# Token Vault ngắn hạn, không gia hạn quá 1 giờ; SPIRE đăng nhập lại bằng token SA mới khi cần.
vault write auth/kubernetes/role/spire-server \
  bound_service_account_names=spire-server bound_service_account_namespaces=spire-server \
  audience=vault alias_name_source=serviceaccount_name \
  token_policies=spire-upstream token_ttl=15m token_max_ttl=1h token_no_default_policy=true
vault read -format=json auth/kubernetes/role/spire-server | sed -n '/"data"/,/^}/p' | grep -E "bound_|audience|token_(policies|ttl|max_ttl)"
vault policy read spire-upstream
EOF
  } | cmd_root_shell
}

case "${1:-}" in
  status) cmd_status ;;
  tls) cmd_tls ;;
  spire) cmd_spire ;;
  init) cmd_init ;;
  unseal) cmd_unseal ;;
  pki) cmd_pki ;;
  verify) cmd_verify ;;
  root-shell) cmd_root_shell ;;
  revoke-roots) cmd_revoke_roots ;;
  *) sed -n '2,12p' "$0"; exit 2 ;;
esac
