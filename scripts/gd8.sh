#!/usr/bin/env bash
# GĐ8 — kịch bản demo (khoảng 15 phút) chạy trên cụm thật. Chạy trên laptop (Git Bash / WSL / Linux).
# Lời dẫn và thứ tự: docs/GD8/demo-script.md. Mỗi cảnh ghi bản in ra màn hình vào docs/GD8/evidence/demo-<TS>/.
#
#   bash scripts/gd8.sh preflight          # kiểm tra cụm trước buổi demo (node, Vault unseal, SPIRE, OPA, pod demo…)
#   bash scripts/gd8.sh scene N [ARGS]     # chạy cảnh N (1…11). Cảnh 2: ARGS=cold để chờ payment-svc về 0 pod
#   bash scripts/gd8.sh all                # cả buổi theo thứ tự demo 1…8, 10, 9, 11; dừng chờ Enter giữa các cảnh
#                                          # (GD8_NOPAUSE=1 để chạy liền); thời lượng từng cảnh → demo-<TS>/timings.txt
#   bash scripts/gd8.sh offline [N]        # dự phòng không cần cụm: cảnh N từ evidence/ (không N = tổng kết cảnh 11)
#   bash scripts/gd8.sh grafana            # đường hầm SSH tới Grafana → http://localhost:3000 (Ctrl+C để đóng)
#   bash scripts/gd8.sh clean              # dọn pod demo (rogue/gd3-attacker, edge/gd4-user)
#
# Biến: GD8_REVOKE_TTL (TTL diễn tập ở cảnh 9, mặc định 2m), GD8_SKIP_KEK=1 (bỏ xoay KEK ở cảnh 9),
#       GD8_SKIP_AUDIT=1 (bỏ kiểm chuỗi băm ở cảnh 10).
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SSH_CFG="$ROOT/infra/ssh_config"
TS="${GD8_TS:-$(date -u +%Y%m%dT%H%M%SZ)}"
EVID="$ROOT/docs/GD8/evidence"; OUT="$EVID/demo-$TS"; RAW="$EVID/raw"
mkdir -p "$RAW"
B=$'\033[1m'; CY=$'\033[36m'; X=$'\033[0m'

s() { ssh -F "$SSH_CFG" -o BatchMode=yes -o ConnectTimeout=15 -o ConnectionAttempts=3 -o ServerAliveInterval=20 "$1" "${@:2}"; }
py() { "$(command -v python || command -v python3)" -X utf8 "$@"; }
jwt_guard() {
  if grep -l -E 'eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.|hvs\.[A-Za-z0-9_-]{20,}|BEGIN [A-Z ]*PRIVATE KEY' "$@" >/dev/null 2>&1; then
    echo "LỖI: phát hiện token/khóa trong bản ghi demo — xóa $*" >&2; rm -f "$@"; exit 1
  fi
}
push() {  # ~/gd8: script cảnh + công cụ của GĐ3–GĐ5; ~/gd6: diễn tập AT-13 (như tests/lab.py)
  tar -czf - -C "$ROOT/scripts/gd8" remote.sh fmt.py -C "$ROOT/scripts/gd3" attack.py -C "$ROOT/scripts/gd4" probe.py \
      -C "$ROOT/scripts/gd5" probe5.py loki_dump.py -C "$ROOT/services" images.lock -C "$ROOT/pki/certs" root-ca.crt \
    | s cp-01 'rm -rf ~/gd8 && mkdir -p ~/gd8 && tar -xzf - -C ~/gd8 && sed -i "s/\r$//" ~/gd8/*.sh ~/gd8/*.py'
}
push_gd6() {
  tar -czf - -C "$ROOT/scripts/gd6" remote.sh mon.py -C "$ROOT/services" images.lock -C "$ROOT/platform/identities" cluster-spiffe-ids.yaml \
    | s cp-01 'rm -rf ~/gd6 && mkdir -p ~/gd6 && tar -xzf - -C ~/gd6 && sed -i "s/\r$//" ~/gd6/*.sh ~/gd6/*.py'
}
r() { s cp-01 "bash ~/gd8/remote.sh $(printf '%q ' "$@")"; }
# rec FILE CMD… : chạy, hiện lên màn hình và ghi bản không màu vào FILE
rec() { local f=$1; shift; mkdir -p "$OUT"; "$@" 2>&1 | tee >(sed -r 's/\x1B\[[0-9;]*m//g' > "$f"); local rc=${PIPESTATUS[0]}; sleep 0.2; jwt_guard "$f"; return "$rc"; }

scene9() {
  local ttl=${GD8_REVOKE_TTL:-2m} raw="$RAW/at13-$TS.jsonl"
  printf '\n%s══ Cảnh 9 — Vòng đời credential: xoay vòng + thu hồi danh tính payment-svc (AT-13, I8), xoay KEK%s\n' "$B$CY" "$X"
  echo "   Diễn tập TTL $ttl (production 1 h): đặt TTL → SVID mới cho pod đang chạy → xoay ở ~½ TTL dưới tải mTLS mỗi 1 s"
  echo "   → xóa ClusterSPIFFEID (thu hồi) → đo revocation-to-deny → cấp lại. Khoảng $(( ${ttl%m} * 2 )) phút; trong lúc chờ: trình bày dashboard Grafana."
  push_gd6
  s cp-01 "bash ~/gd6/remote.sh at13 $ttl" > "$raw" 2> >(sed 's/^/   /' >&2)
  jwt_guard "$raw"
  py "$ROOT/scripts/gd8/offline.py" at13 "$raw"
  echo "   → $raw"
  if [[ -z ${GD8_SKIP_KEK:-} ]]; then
    printf '\n%s── Xoay KEK payments-kek: rotate → thanh toán mới dùng vN+1 → Job rewrap (payment-svc) → retire vN%s\n' "$B" "$X"
    GD5_EVID="$EVID" bash "$ROOT/scripts/gd5.sh" rotate-kek > "$RAW/rotate-console-$TS.txt" 2>&1 || true
    local rf; rf=$(ls -1t "$RAW"/rotate-2*.jsonl 2>/dev/null | head -1)
    if [[ -n $rf ]]; then py "$ROOT/scripts/gd8/offline.py" rows "$rf"; echo "   → $rf"
    else echo "   ✘ không có kết quả xoay KEK — xem $RAW/rotate-console-$TS.txt"; fi
  fi
}
scene10() {
  r s10
  if [[ -z ${GD8_SKIP_AUDIT:-} ]]; then
    printf '\n%s── Kiểm chuỗi băm SHA-256 + điểm neo Ed25519 (Vault Transit) trên log Loki; thử sửa/xóa/chèn trên bản sao%s\n' "$B" "$X"
    # Cửa sổ 60 phút: truy vấn Loki cả ngày quá chậm cho buổi demo. Chuỗi bắt đầu trước cửa sổ được kiểm từ bản ghi
    # đầu tiên (audit_check.py: partial); payment-svc vừa cold start ở cảnh 2/7 nên có chuỗi đủ genesis để thử sửa.
    AUDIT_SINCE="${AUDIT_SINCE:-$(date -u -d '-60 min' +%FT%TZ)}" GD5_EVID="$EVID" bash "$ROOT/scripts/gd5.sh" audit
  fi
}

scene() {
  local n=$1; shift
  case $n in
    1|3|4|5|6|7|8) push; rec "$OUT/scene$n.txt" r "s$n" ;;
    2) push; rec "$OUT/scene2.txt" r s2 "$@" ;;
    9) rec "$OUT/scene9.txt" scene9 ;;
    10) push; rec "$OUT/scene10.txt" scene10 ;;
    11) rec "$OUT/scene11.txt" py "$ROOT/scripts/gd8/offline.py" summary ;;
    *) echo "cảnh 1…11" >&2; return 2 ;;
  esac
}

case "${1:-}" in
  preflight) push; mkdir -p "$EVID"; rec "$EVID/preflight-$TS.txt" r preflight ;;
  scene) shift; scene "$@" ;;
  all)
    push; mkdir -p "$OUT"
    for n in 1 2 3 4 5 6 7 8 10 9 11; do   # cảnh 10 trước 9: cảnh 9 thu hồi danh tính payment-svc tạm thời
      t0=$(date +%s)
      scene "$n" || echo "(cảnh $n có bước khác mong đợi — xem $OUT/scene$n.txt; dự phòng: bash scripts/gd8.sh offline $n)"
      printf 'cảnh %-2s %4s s\n' "$n" "$(( $(date +%s) - t0 ))" >> "$OUT/timings.txt"
      [[ -n ${GD8_NOPAUSE:-} || $n == 11 ]] || read -r -p $'\n[Enter] sang cảnh tiếp theo ' _
    done
    grep -l '✘' "$OUT"/scene*.txt 2>/dev/null | sed 's/^/có ✘: /'
    echo "→ $OUT"; cat "$OUT/timings.txt" ;;
  offline) shift; if [[ -n ${1:-} ]]; then py "$ROOT/scripts/gd8/offline.py" scene "$1"; else py "$ROOT/scripts/gd8/offline.py" summary; fi ;;
  grafana)
    ip=$(s cp-01 "kubectl -n observability get svc grafana -o jsonpath='{.spec.clusterIP}'")
    echo "Grafana: http://localhost:3000  (dashboard 'NT2205 — Khóa, secret và audit (GĐ5)', uid nt2205-gd5)"
    echo "Mật khẩu admin: kubectl -n observability get secret grafana-admin (không in ở đây). Ctrl+C để đóng đường hầm."
    ssh -F "$SSH_CFG" -N -L "3000:$ip:80" cp-01 ;;
  clean) s cp-01 'kubectl -n rogue delete pod gd3-attacker --ignore-not-found --wait=false; kubectl -n edge delete pod gd4-user --ignore-not-found --wait=false' ;;
  *) sed -n '2,15p' "$0"; exit 2 ;;
esac
