#!/usr/bin/env bash
# GĐ3 — xác thực service-to-service (Track C: mTLS, Track D: RFC 9421 qua proxy). Chạy trên laptop (Git Bash).
#
#   bash scripts/gd3.sh test        # pytest trustkit trong image Linux (docker build --target test)
#   bash scripts/gd3.sh images      # build 5 image (GĐ4: + sts) → push GHCR (nếu được) hoặc nạp containerd → ghim digest
#   bash scripts/gd3.sh deploy      # ClusterSPIFFEID (digest mới) + registry ConfigMap + services/k8s/gd3.yaml
#   bash scripts/gd3.sh verify      # luồng dương: order→payment mTLS, order→gateway→Kourier→payment (RFC 9421)
#   bash scripts/gd3.sh negative    # test âm Track C + D (sai ID, hết hạn, sai trust domain, CA tự ký, phát lại, sửa)
#   bash scripts/gd3.sh rotation    # bằng chứng nạp lại SVID không khởi động lại (chạy sau ≥ 30 phút)
#   bash scripts/gd3.sh coldwake    # đường mTLS trực tiếp khi payment-svc ở 0 pod (chờ scale-to-zero, ≤ 12 phút)
#
# Bằng chứng: docs/GD3/evidence/*.txt, thô ở docs/GD3/evidence/raw/*.jsonl, bảng evidence/D3_authentication.csv.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SSH_CFG="$ROOT/infra/ssh_config"
EVID="$ROOT/docs/GD3/evidence"; RAW="$EVID/raw"
REPO="${GHCR_REPO:-ghcr.io/just-vile}"
SVCS=(order-svc payment-svc report-svc gateway sts)   # sts: GĐ4
mkdir -p "$RAW"
TS="$(date -u +%Y%m%dT%H%M%SZ)"

s() { local n=$1; shift; ssh -F "$SSH_CFG" -o BatchMode=yes -o ConnectTimeout=15 -o ConnectionAttempts=3 -o ServerAliveInterval=20 "$n" "$@"; }
kc() { s cp-01 "kubectl $(printf '%q ' "$@")"; }
py() { python -I -X utf8 "$@"; }

cmd_test() {
  local out="$EVID/pytest-$TS.txt"
  { echo "# GĐ3 — pytest trustkit (image Linux, python:3.12-slim) — $(date -u +%FT%TZ)"
    docker build --progress=plain --no-cache-filter test --target test -t nt2205/trustkit-test "$ROOT/services" 2>&1 \
      | grep -E "OpenSSL|passed|failed|error|Error|FAILED" | sed 's/^#[0-9]* [0-9.]* //'
  } | tee "$out"
  grep -q " passed" "$out" && ! grep -q -E "failed|FAILED" "$out"
}

cmd_images() {
  local tmp refs=() src=ghcr
  tmp="$(mktemp -d)"
  for svc in "${SVCS[@]}"; do
    echo "== build $REPO/nt2205-$svc:gd3"
    docker build -q --target service --build-arg SERVICE="$svc" -t "$REPO/nt2205-$svc:gd3" "$ROOT/services" >/dev/null
    refs+=("$REPO/nt2205-$svc:gd3")
  done
  if [[ "${GHCR_PUSH:-1}" == 1 ]]; then
    for r in "${refs[@]}"; do
      if ! docker push -q "$r" >/dev/null 2>"$tmp/push.err"; then src=local; break; fi
    done
  else src=local; fi
  : > "$tmp/lock"
  if [[ $src == ghcr ]]; then
    for svc in "${SVCS[@]}"; do
      echo "$svc $(docker image inspect "$REPO/nt2205-$svc:gd3" --format '{{index .RepoDigests 0}}')   # GHCR" >> "$tmp/lock"
    done
    # Tham chiếu digest từ lần "containerd import" trước (cùng nội dung, khác digest manifest) làm kubelet báo
    # imageID = digest cũ → selector k8s:container-image (digest GHCR) của payment-svc không khớp, pod không có SVID.
    # Xóa các tham chiếu nt2205-*@sha256 không còn được ghim (chỉ xóa tên; lớp image dùng chung vẫn giữ).
    local keep; keep="$(awk '{print $2}' "$tmp/lock" | tr '\n' ' ')"
    for n in wk-01 wk-02; do
      s "$n" "for r in \$(sudo k3s ctr -n k8s.io images ls -q | grep -E '^$REPO/nt2205-[a-z-]+@sha256:'); do
                case ' $keep ' in *\" \$r \"*) ;; *) sudo k3s ctr -n k8s.io images rm \"\$r\" >/dev/null && echo \"   $n: xóa tham chiếu cũ \$r\";; esac
              done" < /dev/null || true
    done
  else
    echo "CẢNH BÁO: không push được lên GHCR ($(head -c 200 "$tmp/push.err" 2>/dev/null)). Cần: docker login ghcr.io bằng PAT có write:packages."
    echo "          Nạp image thẳng vào containerd của wk-01/wk-02 và gắn tham chiếu digest — manifest vẫn ghim theo digest."
    docker save "${refs[@]}" -o "$tmp/images.tar"
    py - "$tmp/images.tar" "$REPO" >> "$tmp/lock" <<'PY'
import json, sys, tarfile
t = tarfile.open(sys.argv[1]); idx = json.load(t.extractfile("index.json"))
for m in idx["manifests"]:
    name = m["annotations"]["io.containerd.image.name"]            # <repo>/nt2205-<svc>:gd3
    repo, svc = name.rsplit(":", 1)[0], name.rsplit("/", 1)[1].split(":")[0].removeprefix("nt2205-")
    print(f"{svc} {repo}@{m['digest']}   # containerd import (chưa có trên GHCR)")
PY
    for n in wk-01 wk-02; do
      echo "== nạp vào containerd của $n"
      gzip -1 < "$tmp/images.tar" | s "$n" 'gunzip | sudo k3s ctr -n k8s.io images import - >/dev/null'
      while read -r svc ref _; do
        s "$n" "sudo k3s ctr -n k8s.io images tag --force ${ref%@*}:gd3 $ref >/dev/null" < /dev/null  # ssh không được ăn stdin của vòng lặp
      done < "$tmp/lock"
      s "$n" "sudo k3s crictl images --digests | grep nt2205- | awk '{print \"   \",\$1,\$2,\$3}'"
    done
  fi
  { echo "# GĐ3 — image service ghim theo digest (scripts/gd3.sh images, $(date -u +%FT%TZ)). Không sửa tay."
    sort "$tmp/lock"; } > "$ROOT/services/images.lock"
  cat "$ROOT/services/images.lock"
  py "$ROOT/scripts/gd3/pin.py" "$ROOT"
  rm -rf "$tmp"
}

cmd_deploy() {
  bash "$ROOT/scripts/cluster.sh" deploy identities services
}

case "${1:-}" in
  test) cmd_test ;;
  images) cmd_images ;;
  deploy) cmd_deploy ;;
  verify|negative|rotation|coldwake) source "$ROOT/scripts/gd3/checks.sh"; "cmd_$1" ;;
  *) sed -n '2,12p' "$0"; exit 2 ;;
esac
