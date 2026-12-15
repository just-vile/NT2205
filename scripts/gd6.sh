#!/usr/bin/env bash
# GĐ6 — kiểm thử đối kháng (Pha 9). Chạy trên laptop (Git Bash / WSL / Linux).
#
#   bash scripts/gd6.sh attacks [pytest-args]  # AT-01…AT-15 + diễn tập (pytest tests/) → evidence/D7_attacks.csv
#   bash scripts/gd6.sh bench [RUNS] [RATE] [DUR]  # k6: P0 / mTLS / mTLS mỗi request bắt tay / mTLS+JWT+OPA / đầy đủ+ủy quyền
#   bash scripts/gd6.sh cold [N]                 # cold start Knative có / không SVID (N lần mỗi biến thể)
#   bash scripts/gd6.sh report                   # evidence/D8_perf.csv + biểu đồ p50/p95/p99, cold start, dòng thời gian AT-13
#   bash scripts/gd6.sh down                     # dọn pod/ksvc/ns của benchmark và pod thử của GĐ6
#
# Bằng chứng: docs/GD6/evidence/ (txt, png), thô (đã kiểm không có token) docs/GD6/evidence/raw/*.jsonl,
# evidence/D7_attacks.csv, evidence/D8_perf.csv.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SSH_CFG="$ROOT/infra/ssh_config"
EVID="$ROOT/docs/GD6/evidence"; RAW="$EVID/raw"
mkdir -p "$RAW"
TS="${GD6_TS:-$(date -u +%Y%m%dT%H%M%SZ)}"

s() { ssh -F "$SSH_CFG" -o BatchMode=yes -o ConnectTimeout=15 -o ConnectionAttempts=3 -o ServerAliveInterval=20 "$1" "${@:2}"; }
py() { python -X utf8 "$@"; }
jwt_guard() {
  if grep -l -E 'eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.|hvs\.[A-Za-z0-9_-]{20,}|BEGIN [A-Z ]*PRIVATE KEY' "$@" >/dev/null 2>&1; then
    echo "LỖI: phát hiện token/khóa trong bằng chứng thô — xóa $*" >&2; rm -f "$@"; exit 1
  fi
}
push_bench() {
  tar -czf - -C "$ROOT/bench" remote.sh server.py cold.py -C "$ROOT/bench/k6" bench.js -C "$ROOT/services" images.lock \
      -C "$ROOT/pki/certs" root-ca.crt \
    | s cp-01 'rm -rf ~/gd6bench && mkdir -p ~/gd6bench && tar -xzf - -C ~/gd6bench && sed -i "s/\r$//" ~/gd6bench/*.sh ~/gd6bench/*.py ~/gd6bench/*.js'
}
rb() { s cp-01 "bash ~/gd6bench/remote.sh $(printf '%q ' "$@")"; }
latest() { ls -1t "$RAW"/$1 2>/dev/null | head -1; }

cmd_attacks() {
  cd "$ROOT"
  GD6_TS="$TS" py -m pytest tests -v -p no:cacheprovider "$@"
}

cmd_bench() {
  local runs=${1:-3} rate=${2:-20} dur=${3:-60s} out="$RAW/bench-$TS.jsonl" cfg r
  push_bench
  rb up
  echo "# khởi động (warm-up 10 s mỗi cấu hình, không ghi)" >&2
  for cfg in p0 mtls mtls_new authz full; do rb run "$cfg" 0 "$rate" 10s >/dev/null; done
  : > "$out"
  for r in $(seq "$runs"); do   # xen kẽ cấu hình trong mỗi vòng → nhiễu theo thời gian chia đều cho mọi cấu hình
    for cfg in p0 mtls mtls_new authz full; do
      echo "# lần $r/$runs: $cfg ($rate req/s, $dur)" >&2
      rb run "$cfg" "$r" "$rate" "$dur" | grep '^{' | tee -a "$out" | py -c "
import json,sys
for l in sys.stdin:
    d=json.loads(l); m=d.get('metrics',{}); e=m.get('e2e_ms',{})
    print(f\"  {d['cfg']:9} run {d['run']}: n={e.get('count')} p50={e.get('med',0):.2f} p95={e.get('p(95)',0):.2f} p99={e.get('p(99)',0):.2f} ms  lỗi={(m.get('op_failed') or {}).get('count',0)} bỏ={(m.get('dropped_iterations') or {}).get('count',0)} rc={d.get('k6_rc')}\")"
    done
  done
  jwt_guard "$out"
  echo "→ $out"
}

cmd_cold() {
  local n=${1:-8} out="$RAW/cold-$TS.jsonl"
  push_bench
  rb up >/dev/null
  rb cold "$n" | grep '^{' | tee "$out"
  jwt_guard "$out"
  echo "→ $out"
}

cmd_report() {
  local b c m1 m2 r13
  b=$(latest 'bench-*.jsonl'); c=$(latest 'cold-*.jsonl'); m1=$(latest 'at13-mtls-*.jsonl'); m2=$(latest 'at13-wlapi-*.jsonl'); r13=$(latest 'gd6-at13-*.jsonl')
  py "$ROOT/bench/report.py" ${b:+--bench "$b"} ${c:+--cold "$c"} ${m1:+--at13-mtls "$m1"} ${m2:+--at13-wlapi "$m2"} ${r13:+--at13-rows "$r13"} \
     --d7 "$ROOT/evidence/D7_attacks.csv" --csv "$ROOT/evidence/D8_perf.csv" --outdir "$EVID" --tag "$TS"
}

cmd_down() {
  push_bench; rb down
  s cp-01 'kubectl delete pod -A -l nt2205.lab/test=gd6 --ignore-not-found --wait=false >/dev/null; echo dọn xong'
}

case "${1:-}" in
  attacks) shift; cmd_attacks "$@" ;;
  bench) shift; cmd_bench "$@" ;;
  cold) shift; cmd_cold "$@" ;;
  report) cmd_report ;;
  down) cmd_down ;;
  *) sed -n '2,12p' "$0"; exit 2 ;;
esac
