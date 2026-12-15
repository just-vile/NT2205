#!/usr/bin/env bash
# GĐ5 — khóa, secret và audit (Track H). Chạy trên laptop.
#
#   bash scripts/gd5.sh test        # pytest trustkit (image Linux): audit chain/JCS, envelope, DB động, ...
#   bash scripts/gd5.sh platform    # chứng chỉ PostgreSQL (pki_int), CSDL shop + vault_admin, vault/setup.sh, observability
#   bash scripts/gd5.sh deploy      # registry v4 + 5 service (image ghim digest)
#   bash scripts/gd5.sh verify      # luồng dương: envelope AES-256-GCM + KEK Transit, user DB động
#   bash scripts/gd5.sh keys        # AT-12: report-svc/service khác không dùng được payments-kek; quyền DB tối thiểu
#   bash scripts/gd5.sh tamper      # AT-12b: superuser DB sửa ciphertext/wDEK/tenant → không giải được, rồi khôi phục
#   bash scripts/gd5.sh dbcreds     # credential DB động: liệt kê, thu hồi lease payment-svc, service tự xin lại
#   bash scripts/gd5.sh rotate-kek  # xoay KEK: rotate → thanh toán mới vN+1 → Job rewrap → retire vN (make rotate-kek)
#   bash scripts/gd5.sh audit       # tải log từ Loki, kiểm chuỗi băm + chữ ký điểm neo, thử sửa/xóa/chèn (bản sao)
#   bash scripts/gd5.sh secrets     # AT-14: gitleaks trên repo (file theo dõi + chưa ignore) và image; kiểm kê Secret pod
#   bash scripts/gd5.sh disk        # CHK-EBS (TR-20): đĩa node không chứa khóa CA (Root/pki_int/SPIRE), unseal key, token
#   bash scripts/gd5.sh dashboard   # sinh lại dashboard Grafana (JSON) và kiểm tra Grafana đã nạp + truy vấn có dữ liệu
#   bash scripts/gd5.sh report      # gộp lần chạy mới nhất → evidence/D6_key_use.csv + docs/GD5/evidence/summary-*.txt
#
# Bằng chứng: docs/GD5/evidence/*.txt|json, thô (đã bỏ token) docs/GD5/evidence/raw/*.jsonl, evidence/D6_key_use.csv.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SSH_CFG="$ROOT/infra/ssh_config"
EVID="${GD5_EVID:-$ROOT/docs/GD5/evidence}"; RAW="$EVID/raw"   # GĐ6 (tests/) đặt GD5_EVID → bằng chứng AT-14 vào docs/GD6
mkdir -p "$RAW"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
GITLEAKS_IMAGE="zricethezav/gitleaks:v8.28.0"

s() { ssh -F "$SSH_CFG" -o BatchMode=yes -o ConnectTimeout=15 -o ConnectionAttempts=3 -o ServerAliveInterval=20 "$1" "${@:2}"; }
py() { python -I -X utf8 "$@"; }
vaultsh() { bash "$ROOT/vault/vault.sh" "$@"; }

push_gd5() {
  tar -czf - -C "$ROOT/scripts/gd5" probe5.py remote.sh lib.py loki_dump.py dash_check.py -C "$ROOT/scripts/gd4" probe.py \
      -C "$ROOT/services" images.lock -C "$ROOT/pki/certs" root-ca.crt \
    | s cp-01 'rm -rf ~/gd5 && mkdir -p ~/gd5 && tar -xzf - -C ~/gd5'
}
remote5() { s cp-01 "bash ~/gd5/remote.sh $(printf '%q ' "$@")"; }
since_now() { date -u -d '-5 seconds' +%FT%TZ 2>/dev/null || date -u +%FT%TZ; }
show() {  # bảng tóm tắt từ dòng JSON
  py -c "
import json,sys
for l in sys.stdin:
    if not l.startswith('{'): print(l, end=''); continue
    r=json.loads(l)
    if 'id' not in r: continue
    print(f\"{r['id']:10} {str(r.get('actual_status')):5} {str(r.get('actual_reason') or '')[:44]:44} {'ĐẠT' if r.get('pass') else 'TRƯỢT'}\" + (f\"  check_error={r.get('check_error')}\" if r.get('check_error') else ''))"
}
jwt_guard() {  # không token nào lọt vào bằng chứng (JWT = 3 đoạn base64url, đoạn đầu "eyJ"; token Vault hvs.)
  if grep -l -E 'eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.|hvs\.[A-Za-z0-9_-]{20,}' "$@" >/dev/null 2>&1; then
    echo "LỖI: phát hiện token trong bằng chứng thô — xóa $*" >&2; rm -f "$@"; exit 1
  fi
}
collect_logs() {  # NAME SINCE [rewrap]
  local logs="$RAW/$1-logs-$TS.jsonl" vlogs="$RAW/$1-vault-$TS.jsonl"
  sleep 2
  # chỉ giữ sự kiện từ mốc SINCE (log Job rewrap chỉ thêm cho lần xoay KEK)
  remote5 logs "$2" "${3:-}" | grep '^{' | py -c "
import json,sys
since=sys.argv[1]
for l in sys.stdin:
    try: ts=json.loads(l).get('ts','')
    except ValueError: continue
    if ts>=since: sys.stdout.write(l)" "$2" > "$logs" || true
  remote5 vaultlogs "$2" > "$vlogs" || true
  jwt_guard "$logs" "$vlogs"
  echo "log: $logs ($(wc -l < "$logs") sự kiện), vault audit: $vlogs ($(wc -l < "$vlogs") dòng)"
}

cmd_test() {
  local out="$EVID/test-$TS.txt"
  {
    echo "# GĐ5 — kiểm thử thư viện trustkit — $(date -u +%FT%TZ)"
    echo; echo "## pytest trustkit (image Linux)"
    docker build --progress=plain --no-cache-filter test --target test -t nt2205/trustkit-test "$ROOT/services" 2>&1 \
      | grep -E "passed|failed|error|Error|FAILED" | sed 's/^#[0-9]* [0-9.]* //'
    echo; echo "## kiểm tra cú pháp script GĐ5"
    bash -n "$ROOT/vault/setup.sh" && bash -n "$ROOT/vault/vault.sh" && bash -n "$ROOT/scripts/gd5/remote.sh" && echo "bash -n ok"
    py -m py_compile "$ROOT/scripts/gd5/"*.py && echo "py_compile ok"
  } 2>&1 | tee "$out"
  grep -q " passed" "$out" && ! grep -q -E "failed|FAILED" "$out"
}

cmd_platform() {
  vaultsh tls-svc postgres
  bash "$ROOT/scripts/cluster.sh" deploy postgres
  vaultsh setup
  py "$ROOT/scripts/gd5/dashboard.py"
  bash "$ROOT/scripts/cluster.sh" deploy observability
}

cmd_deploy() { bash "$ROOT/scripts/cluster.sh" deploy identities services; }

run_case() {  # verify|keys|tamper
  local raw="$RAW/$1-$TS.jsonl" since
  push_gd5; since="$(since_now)"
  remote5 "$1" | tee "$raw" | show
  jwt_guard "$raw"
  echo "thô: $raw ($(grep -c '^{' "$raw") ca)"
  collect_logs "$1" "$since"
}

vault_step() {  # ID DESC CMD... → một dòng JSON bằng chứng cho thao tác quản trị chạy từ laptop (root token tạm)
  local id=$1 desc=$2 out rc=0; shift 2
  out="$("$@" 2>&1)" || rc=$?
  py -c "
import json,sys
o=sys.argv[3]
print(json.dumps({'id':sys.argv[1],'at':'','track':'H','layer':'vault','actor':'operator (root token tạm, vault.sh)',
  'target':sys.argv[4],'expected_status':'0','expected_reason':'','desc':sys.argv[2],'actual_status':int(sys.argv[5]),
  'actual_reason':None,'output':[l for l in o.splitlines() if l.strip() and 'token' not in l.lower()][-6:],
  'pass':sys.argv[5]=='0','ts_end':__import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z')}, ensure_ascii=False))" "$id" "$desc" "$out" "$*" "$rc"
}

cmd_dbcreds() {
  local raw="$RAW/dbcreds-$TS.jsonl" since
  push_gd5; since="$(since_now)"
  {
    remote5 dbcreds-pre
    vault_step DB-10 "Thu hồi mọi lease database/creds/payment-svc (vault lease revoke -prefix) — mô phỏng lộ credential" \
      vaultsh lease-revoke payment-svc
    sleep 3
    remote5 dbcreds-post
  } | tee "$raw" | show
  jwt_guard "$raw"
  collect_logs dbcreds "$since"
}

cmd_rotate_kek() {
  local raw="$RAW/rotate-$TS.jsonl" since
  push_gd5; since="$(since_now)"
  {
    remote5 rotate-pre
    vault_step ROT-10 "vault write -f transit/keys/payments-kek/rotate" vaultsh rotate-kek rotate
    remote5 rotate-mid
    vault_step ROT-20 "Retire phiên bản cũ: min_decryption_version = min_encryption_version = latest (sau khi rewrap xong)" \
      vaultsh rotate-kek retire
    remote5 rotate-post
  } | tee "$raw" | show
  jwt_guard "$raw"
  collect_logs rotate "$since" rewrap
}

cmd_audit() {
  # Cửa sổ: từ lúc pod nt2205 cũ nhất còn chạy khởi động (chuỗi có genesis) tới hiện tại; AUDIT_SINCE=RFC3339 để đặt tay.
  local since="${AUDIT_SINCE:-}" until raw="$RAW/audit-loki-$TS.jsonl" vraw="$RAW/audit-vault-loki-$TS.jsonl"
  local keys="$EVID/audit-anchor-keys.json"
  push_gd5
  if [[ -z $since ]]; then
    since=$(s cp-01 "kubectl get pods -A -l app.kubernetes.io/part-of=nt2205 -o jsonpath='{range .items[*]}{.status.startTime}{\"\\n\"}{end}'" | sort | head -1)
    since=$(date -u -d "$since - 60 seconds" +%FT%TZ)
  fi
  until=$(date -u +%FT%TZ)
  echo "cửa sổ Loki: $since → $until"
  s cp-01 "python3 ~/gd5/loki_dump.py '{namespace=~\"shop|edge|security\", container=\"app\"}' $since $until" > "$raw"
  s cp-01 "python3 ~/gd5/loki_dump.py '{audit=\"vault\"}' $since $until" > "$vraw"
  jwt_guard "$raw" "$vraw"
  echo "Loki: $(wc -l < "$raw") dòng service, $(wc -l < "$vraw") dòng Vault audit"
  vaultsh anchor-keys "$keys" >/dev/null
  # không -I: cần cryptography (site-packages người dùng)
  python -X utf8 "$ROOT/scripts/gd5/audit_check.py" --loki "$raw" --vault-loki "$vraw" --keys "$keys" \
     --out "$EVID/audit-chain-$TS.json" --summary "$EVID/audit-$TS.txt"
  gzip -9f "$raw" "$vraw"   # bản dump Loki lớn: giữ nén (audit_check.py đọc được .gz)
}

cmd_dashboard() {
  local out="$EVID/dashboard-$TS.jsonl"
  py "$ROOT/scripts/gd5/dashboard.py"
  bash "$ROOT/scripts/cluster.sh" deploy dashboards >/dev/null
  echo "chờ Grafana nạp lại ConfigMap (kubelet + provisioning)…"; sleep 75
  push_gd5
  s cp-01 "python3 ~/gd5/dash_check.py nt2205-gd5 ${DASH_RANGE:-6h}" | tee "$out" | py -c "
import json,sys
for l in sys.stdin:
    r=json.loads(l)
    if 'dashboard' in r: print(f\"{r['dashboard']} (uid {r['uid']}, thư mục {r['folder']}, provisioned={r['provisioned']}, {r['panels']} panel)\")
    elif r.get('summary'): print(f\"truy vấn có dữ liệu: {r['with_data']}/{r['queries']}\"); sys.exit(0 if r['with_data']==r['queries'] else 1)
    else: print(f\"  {r['panel']:3} {r['type']:10} {r['title'][:52]:52} series={r['series']:<3} rows={r['rows']:<5} {'có dữ liệu' if r['has_data'] else 'TRỐNG '+str(r.get('error') or '')}\")"
}

cmd_disk() {
  # CHK-EBS (TR-20): khóa CA cần bảo vệ = Root offline + pki_int (Vault) + CA X.509 của SPIRE (đang dùng).
  # Lấy chứng chỉ CÔNG KHAI: Root từ repo, pki_int + CA SPIRE từ chuỗi của một X.509-SVID mint (bỏ leaf).
  local out="$EVID/disk-$TS.jsonl" tmp fps="" n
  tmp="$(mktemp -d)"
  s cp-01 'kubectl -n spire-server exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server x509 mint \
    -spiffeID spiffe://nt2205.lab/gd5/disk-check -ttl 60s -socketPath /tmp/spire-server/private/api.sock 2>/dev/null' \
    | awk '/^X509-SVID:/{f=1;next} /^Private key:/{f=0} /^Root CAs:/{f=2;next} f' \
    | awk '/BEGIN CERT/{n++} {print > ("'"$tmp"'/c" n ".pem")}'
  for f in "$ROOT/pki/certs/root-ca.crt" "$tmp"/c*.pem; do
    [[ $f == "$tmp/c1.pem" ]] && continue   # leaf SVID (khóa riêng in ra ở trên bị bỏ, không ghi)
    fps+=" $(openssl x509 -in "$f" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1)"
    echo "CA bảo vệ: $(openssl x509 -in "$f" -noout -subject | sed 's/^subject=//')" >&2
  done
  rm -rf "$tmp"
  : > "$out"
  for n in cp-01 wk-01 wk-02; do
    s "$n" "sudo bash -s $n $fps" < "$ROOT/scripts/gd5/disk_check.sh" | tee -a "$out" | py -c "
import json,sys
r=json.loads(sys.stdin.read())
print(f\"{r['node']}: {r['files_scanned']} file, khóa riêng {len(r['private_keys'])} {r['private_keys_by_class']}, khóa CA bảo vệ {len(r['protected_ca_keys_found'])}, unseal/root-token {len(r['unseal_or_root_token_files'])}, token Vault {len(r['vault_token_files'])}, Vault PEM {r['vault_data_files_with_pem']}, SPIRE datastore PEM {r['spire_datastore_files_with_private_key']}, k3s secrets-encryption {r['k3s_secrets_encryption']}\")"
  done
  echo "bằng chứng: $out"
}

winpath() { (cd "$1" && pwd -W 2>/dev/null || pwd); }
gitleaks() { MSYS_NO_PATHCONV=1 docker run --rm -v "$(winpath "$ROOT")/.gitleaks.toml:/cfg/gitleaks.toml:ro" "$@"; }
cmd_secrets() {
  # AT-14: gitleaks (--redact: báo cáo không chứa giá trị) trên (1) cây làm việc = file theo dõi + chưa bị ignore
  # (access-key, *.key, unseal* … nằm ngoài repo theo .gitignore), (2) lịch sử git, (3) /app + Env của image;
  # (4) kiểm kê Secret mà pod dùng trong cluster (chỉ tên). So với P0: API_KEY + DATABASE_URL tĩnh trong Secret p0-env.
  local tmp out="$EVID/secrets-$TS.txt" svc
  tmp="$(mktemp -d)"; mkdir -p "$tmp/tree" "$tmp/img" "$tmp/rep"
  (cd "$ROOT" && git ls-files -co --exclude-standard -z | tar --null --ignore-failed-read -T - -cf - 2>/dev/null) | tar -xf - -C "$tmp/tree"
  local T R I O; T="$(winpath "$tmp/tree")"; R="$(winpath "$ROOT")"; I="$(winpath "$tmp/img")"; O="$(winpath "$tmp/rep")"
  gitleaks -v "$T:/src:ro" -v "$O:/out" "$GITLEAKS_IMAGE" dir /src --redact --no-banner --exit-code 0 --config /cfg/gitleaks.toml \
    --report-format json --report-path /out/repo.json >/dev/null 2>&1 || true
  gitleaks -v "$R:/repo:ro" -v "$O:/out" "$GITLEAKS_IMAGE" git /repo --redact --no-banner --exit-code 0 --config /cfg/gitleaks.toml \
    --report-format json --report-path /out/history.json >/dev/null 2>&1 || true
  [[ -s "$tmp/rep/history.json" ]] || gitleaks -v "$R:/repo:ro" -v "$O:/out" --entrypoint sh "$GITLEAKS_IMAGE" -c \
    'git config --global --add safe.directory /repo && gitleaks git /repo --redact --no-banner --exit-code 0 --config /cfg/gitleaks.toml --report-format json --report-path /out/history.json' >/dev/null 2>&1 || true
  printf '{' > "$tmp/rep/env.json"; local first=1 img id
  for svc in gateway order-svc payment-svc report-svc sts p0; do
    img="ghcr.io/just-vile/nt2205-$svc:gd3"; [[ $svc == p0 ]] && img="nt2205/p0-svc:gd1"
    docker image inspect "$img" >/dev/null 2>&1 || { echo "bỏ qua $img (không có image local)" >&2; continue; }
    id=$(docker create "$img"); mkdir -p "$tmp/img/$svc"
    docker export "$id" | tar -xf - -C "$tmp/img/$svc" app 2>/dev/null || true
    docker rm "$id" >/dev/null
    [[ $first == 1 ]] || printf ',' >> "$tmp/rep/env.json"; first=0
    printf '"%s":%s' "$img" "$(docker image inspect "$img" --format '{{json .Config.Env}}' | py -c 'import json,sys; print(json.dumps([e.split("=",1)[0] for e in json.load(sys.stdin) or []]))')" >> "$tmp/rep/env.json"
  done
  printf '}' >> "$tmp/rep/env.json"
  gitleaks -v "$I:/src:ro" -v "$O:/out" "$GITLEAKS_IMAGE" dir /src --redact --no-banner --exit-code 0 --config /cfg/gitleaks.toml \
    --report-format json --report-path /out/images.json >/dev/null 2>&1 || true
  # đối chứng dương: file kiểu P0 (API_KEY + DATABASE_URL, giá trị ngẫu nhiên vừa sinh) phải bị phát hiện
  mkdir -p "$tmp/canary"
  printf 'API_KEY = "p0-%s"\nDATABASE_URL=postgresql://p0_app:%s@pg-rw.data.svc:5432/shop_p0\n' \
    "$(openssl rand -hex 20)" "$(openssl rand -base64 24 | tr -d '/+=')" > "$tmp/canary/p0.env"
  gitleaks -v "$(winpath "$tmp/canary"):/src:ro" -v "$O:/out" "$GITLEAKS_IMAGE" dir /src --redact --no-banner --exit-code 0 \
    --config /cfg/gitleaks.toml --report-format json --report-path /out/canary.json >/dev/null 2>&1 || true
  push_gd5
  remote5 secrets > "$tmp/rep/cluster.jsonl"
  local rc=0
  py "$ROOT/scripts/gd5/secrets_report.py" --repo "$tmp/rep/repo.json" --history "$tmp/rep/history.json" \
     --images "$tmp/rep/images.json" --image-env "$tmp/rep/env.json" --canary "$tmp/rep/canary.json" --cluster "$tmp/rep/cluster.jsonl" --out "$out" || rc=$?
  cp "$tmp/rep/cluster.jsonl" "$RAW/secrets-cluster-$TS.jsonl"
  rm -rf "$tmp"
  echo "bằng chứng: $out"; return $rc
}

latest() { ls -1t "$RAW"/$1-2*.jsonl 2>/dev/null | head -1 || true; }
cmd_report() {
  local cases=() logs=() vlogs=() k f
  for k in verify keys tamper dbcreds rotate; do
    f="$(latest "$k")"; [[ -n "$f" ]] && cases+=("$f")
    f="$(ls -1t "$RAW"/$k-logs-*.jsonl 2>/dev/null | head -1 || true)"; [[ -n "$f" ]] && logs+=("$f")
    f="$(ls -1t "$RAW"/$k-vault-2*.jsonl 2>/dev/null | head -1 || true)"; [[ -n "$f" ]] && vlogs+=("$f")
  done
  [[ ${#cases[@]} -gt 0 ]] || { echo "chưa có kết quả"; return 1; }
  py "$ROOT/scripts/gd5/report.py" --cases "${cases[@]}" --logs "${logs[@]}" --vault "${vlogs[@]}" \
     --d6 "$ROOT/evidence/D6_key_use.csv" --summary "$EVID/summary-$TS.txt"
}

case "${1:-}" in
  test) cmd_test ;;
  platform) cmd_platform ;;
  deploy) cmd_deploy ;;
  verify|keys|tamper) run_case "$1" ;;
  dbcreds) cmd_dbcreds ;;
  rotate-kek) cmd_rotate_kek ;;
  audit) cmd_audit ;;
  secrets) cmd_secrets ;;
  dashboard) cmd_dashboard ;;
  disk) cmd_disk ;;
  report) cmd_report ;;
  *) sed -n '2,18p' "$0"; exit 2 ;;
esac
