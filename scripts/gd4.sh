#!/usr/bin/env bash
# GĐ4 — phân quyền (Track E: OPA/Rego + PEP fail-closed) và ủy quyền (Track F: STS RFC 8693). Chạy trên laptop.
#
#   bash scripts/gd4.sh test         # opa test + opa check --strict (docker), manifest policy, pytest trustkit
#   bash scripts/gd4.sh platform     # Vault Transit/JWT auth, chứng chỉ pki_int cho OPA/Keycloak/gateway, OPA + policy, Keycloak
#   bash scripts/gd4.sh deploy       # registry v3 + services (5 service, image ghim digest)
#   bash scripts/gd4.sh verify       # luồng dương user → gateway → order-svc → sts → payment-svc (2 đường)
#   bash scripts/gd4.sh authz        # AT-08 (authenticated-but-unauthorized), AT-10, AT-11 (≈ 4 phút: chờ token hết hạn)
#   bash scripts/gd4.sh failclosed   # AT-09: OPA 0 pod / OPA bị chặn mạng → mọi request bị từ chối; rồi khôi phục
#   bash scripts/gd4.sh report       # gộp lần chạy mới nhất của verify/authz/failclosed → evidence/D4, D5 + chuỗi gọi
#
# Bằng chứng: docs/GD4/evidence/*.txt, thô (đã bỏ token) docs/GD4/evidence/raw/*.jsonl,
#             evidence/D4_authz.csv, evidence/D5_delegation.csv.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SSH_CFG="$ROOT/infra/ssh_config"
EVID="$ROOT/docs/GD4/evidence"; RAW="$EVID/raw"
mkdir -p "$RAW"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OPA_IMAGE="openpolicyagent/opa:1.19.0"   # = versions.lock (chart opa-kube-mgmt 11.0.14)

s() { ssh -F "$SSH_CFG" -o BatchMode=yes -o ConnectTimeout=15 -o ConnectionAttempts=3 -o ServerAliveInterval=20 "$1" "${@:2}"; }
py() { python -I -X utf8 "$@"; }

push_gd4() {
  tar -czf - -C "$ROOT/scripts/gd4" probe.py remote.sh -C "$ROOT/services" images.lock -C "$ROOT/pki/certs" root-ca.crt \
    | s cp-01 'rm -rf ~/gd4 && mkdir -p ~/gd4 && tar -xzf - -C ~/gd4'
}
remote4() { s cp-01 "bash ~/gd4/remote.sh $(printf '%q ' "$@")"; }

cmd_test() {
  local out="$EVID/test-$TS.txt" pol
  pol="$(cd "$ROOT/policies" && pwd -W 2>/dev/null || pwd)"
  {
    echo "# GĐ4 — kiểm thử policy + thư viện — $(date -u +%FT%TZ)"
    echo; echo "## opa test ($OPA_IMAGE)"
    MSYS_NO_PATHCONV=1 docker run --rm -v "$pol:/policies:ro" "$OPA_IMAGE" test /policies -v 2>&1 | tail -n 45
    echo; echo "## opa check --strict"
    MSYS_NO_PATHCONV=1 docker run --rm -v "$pol:/policies:ro" "$OPA_IMAGE" check --strict /policies/nt2205 && echo "ok"
    echo; echo "## policies/manifest.json khớp nội dung Rego"
    py "$ROOT/scripts/gd4/policy_manifest.py" check
    echo; echo "## pytest trustkit (image Linux)"
    docker build --progress=plain --no-cache-filter test --target test -t nt2205/trustkit-test "$ROOT/services" 2>&1 \
      | grep -E "passed|failed|error|Error|FAILED" | sed 's/^#[0-9]* [0-9.]* //'
  } 2>&1 | tee "$out"
  grep -q "^PASS: " "$out" && ! grep -q -E "^FAIL|failed|FAILED" "$out"
}

cmd_platform() {
  bash "$ROOT/vault/vault.sh" setup
  bash "$ROOT/vault/vault.sh" tls-svc opa keycloak gateway
  bash "$ROOT/scripts/cluster.sh" deploy secrets opa keycloak
}

cmd_deploy() { bash "$ROOT/scripts/cluster.sh" deploy identities services; }

run_case() {  # verify|authz|failclosed
  local raw="$RAW/$1-$TS.jsonl" logs="$RAW/$1-logs-$TS.jsonl" since
  push_gd4
  since="$(date -u -d '-5 seconds' +%FT%TZ 2>/dev/null || date -u +%FT%TZ)"
  remote4 "$1" | tee "$raw" | py -c "
import json,sys
for l in sys.stdin:
    if not l.startswith('{'): continue
    r=json.loads(l)
    print(f\"{r['id']:9} {str(r.get('actual_status')):5} {str(r.get('actual_reason') or '')[:34]:34} pv={r.get('policy_version')} {'ĐẠT' if r.get('pass') else 'TRƯỢT'}\")"
  sleep 2
  remote4 logs "$since" | grep '^{' > "$logs" || true
  # không token nào được lọt vào bằng chứng (JWT = 3 đoạn base64url, đoạn đầu "eyJ")
  if grep -l -E 'eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.' "$raw" "$logs" >/dev/null 2>&1; then
    echo "LỖI: phát hiện JWT trong bằng chứng thô — xóa $raw $logs" >&2; rm -f "$raw" "$logs"; exit 1
  fi
  echo "thô: $raw ($(wc -l < "$raw") ca), log: $logs ($(wc -l < "$logs") sự kiện)"
  cmd_report
}

latest() { ls -1t "$RAW"/$1-2*.jsonl 2>/dev/null | head -1 || true; }
cmd_report() {
  local cases=() logs=() k f
  for k in verify authz failclosed; do
    f="$(latest "$k")"; [[ -n "$f" ]] && cases+=("$f")
    f="$(ls -1t "$RAW"/$k-logs-*.jsonl 2>/dev/null | head -1 || true)"; [[ -n "$f" ]] && logs+=("$f")
  done
  [[ ${#cases[@]} -gt 0 ]] || { echo "chưa có kết quả"; return 1; }
  py "$ROOT/scripts/gd4/report.py" --cases "${cases[@]}" --logs "${logs[@]}" \
     --d4 "$ROOT/evidence/D4_authz.csv" --d5 "$ROOT/evidence/D5_delegation.csv" \
     --summary "$EVID/summary-$TS.txt" --chain "$EVID/chain-$TS.txt"
}

case "${1:-}" in
  test) cmd_test ;;
  platform) cmd_platform ;;
  deploy) cmd_deploy ;;
  verify|authz|failclosed) run_case "$1" ;;
  report) cmd_report ;;
  *) sed -n '2,14p' "$0"; exit 2 ;;
esac
