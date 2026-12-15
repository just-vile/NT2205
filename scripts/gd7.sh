#!/usr/bin/env bash
# GĐ7 — Đánh giá (Pha 10). Chạy trên laptop (Git Bash / WSL / Linux). Không cần bật lab.
#
#   bash scripts/gd7.sh pqc [N]   # Track J (rút gọn): bắt tay TLS 1.3 của trustkit theo nhóm, trong image payment-svc
#                                 #   (Docker cục bộ) → docs/GD7/evidence/raw/pqc-<TS>.jsonl
#   bash scripts/gd7.sh d1        # evidence/D1_service_ontology.csv (suy từ D2)
#   bash scripts/gd7.sh d9        # evidence/D9_pqc.csv + docs/GD7/evidence/pqc-summary.txt
#   bash scripts/gd7.sh trace     # kiểm ma trận truy vết với evidence/ → docs/GD7/evidence/trace-check.txt (mã 1 nếu lỗi)
#   bash scripts/gd7.sh all       # pqc + d1 + d9 + trace
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RAW="$ROOT/docs/GD7/evidence/raw"
mkdir -p "$RAW"
TS="${GD7_TS:-$(date -u +%Y%m%dT%H%M%SZ)}"
py() { python -X utf8 "$@"; }
# Đường dẫn cho bind mount của Docker Desktop trên Windows (Git Bash) / Linux.
hostpath() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi; }

cmd_pqc() {
  local n=${1:-300} img
  img="$(awk '$1=="payment-svc"{print $2}' "$ROOT/services/images.lock")"
  [ -n "$img" ] || { echo "không thấy payment-svc trong services/images.lock" >&2; exit 1; }
  docker image inspect "$img" >/dev/null 2>&1 || docker pull "$img"
  echo "# image $img, n=$n" >&2
  MSYS_NO_PATHCONV=1 docker run --rm --network none -e NT2205_IMAGE="$img" \
    -v "$(hostpath "$ROOT/scripts/gd7"):/gd7:ro" -v "$(hostpath "$RAW"):/out" \
    --entrypoint python "$img" /gd7/pqc.py run "/out/pqc-$TS.jsonl" "$n"
  echo "→ $RAW/pqc-$TS.jsonl"
}

case "${1:-}" in
  pqc)   shift; cmd_pqc "$@" ;;
  d1)    py "$ROOT/scripts/gd7/build.py" d1 ;;
  d9)    py "$ROOT/scripts/gd7/build.py" d9 ;;
  trace) py "$ROOT/scripts/gd7/build.py" trace ;;
  all)   cmd_pqc; py "$ROOT/scripts/gd7/build.py" all ;;
  *) sed -n '2,10p' "$0"; exit 2 ;;
esac
