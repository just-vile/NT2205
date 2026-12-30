#!/usr/bin/env bash
# GĐ8 — chạy thử KB5 của clip (docs/GD8/huong-dan-quay-clip.md §8) không cần người: gõ đúng các lệnh ở tab A, thay
# Ctrl+C bằng điều kiện dừng; tab B (watch_mtls) chạy nền. Khoảng 4–5 phút.
#   ssh -F infra/ssh_config cp-01 'bash -s' < scripts/gd8/clip_kb5.sh > kb5.txt
# Luôn khôi phục ClusterSPIFFEID payment-svc khi thoát, kể cả khi lỗi giữa chừng.
source ~/demo/clip.sh >/dev/null 2>&1; pods >/dev/null; wake
B=$(mktemp); WATCH="" KEEP=""
restore() { kubectl apply -f ~/gd6/cluster-spiffe-ids.yaml >/dev/null 2>&1
  [[ -z $(kubectl get clusterspiffeid payment-svc -o jsonpath='{.spec.ttl}') ]] \
    || kubectl patch clusterspiffeid payment-svc --type=json -p '[{"op":"remove","path":"/spec/ttl"}]' >/dev/null; }
finish() { [[ -n $WATCH ]] && kill "$WATCH" 2>/dev/null; kill "$KEEP" 2>/dev/null; restore; }
trap finish EXIT
run() { printf '\n$ %s\n' "$1"; eval "$1" </dev/null; }
step() { printf '\n── %s\n' "$1"; }
serial() { jq -r .serial <<<"${1#* }"; }
# loop <số giây tối đa> <mẫu hàm dừng>: vòng while của bước 2/3
loop() { local end=$((SECONDS+$1)) l; while sleep 2 && ((SECONDS<end)); do l="$(date +%T) $(svid)"; echo "$l"; "$2" "$l" && return 0; done; echo "!! quá $1 s"; return 1; }

keepalive; KEEP=$!
( watch_mtls > "$B" 2>/dev/null ) & WATCH=$!
step "Bước 1. Tab B: gọi mTLS liên tục (chạy nền, xem cuối bản ghi)"; sleep 6; tail -3 "$B"

step "Bước 2. Tab A: rút TTL xuống 2 phút"
run 'svid'
T0=$(date +%s); run "date +%T; kubectl patch clusterspiffeid payment-svc --type=merge -p '{\"spec\":{\"ttl\":\"2m\"}}'"
printf "\n\$ while sleep 2; do printf '%%s ' \$(date +%%T); svid; done\n"
short() { [[ $(jq -r '.ttl_s|floor' <<<"${1#* }") -le 135 ]]; }
loop 60 short || exit 1; T1=$(date +%s); S1=$(svid | jq -r .serial)

step "Bước 3. Chờ xoay vòng ở khoảng nửa đời (vòng lặp vẫn chạy)"
turned() { [[ $(serial "$1") != "$S1" ]]; }
loop 120 turned || exit 1; T2=$(date +%s)

step "Bước 4. Thu hồi"
run 'svid'
TR=$(date +%s); run 'date +%T; kubectl delete clusterspiffeid payment-svc'
run 'entry $PAYMENT'

step "Bước 5–6. Chờ hết hạn; tab B chuyển từ 200 sang lỗi"
denied() { tail -2 "$B" | grep -c 'expired' | grep -q 2; }
for _ in $(seq 160); do denied && break; sleep 1; done
D=$(awk '/expired/{print $1; exit}' "$B"); echo "bị từ chối lần đầu lúc $D, sau $(( $(date -u -d "$D" +%s) - TR )) s kể từ khi thu hồi"

step "Bước 7. Khôi phục"
TA=$(date +%s); run 'date +%T; kubectl apply -f ~/gd6/cluster-spiffe-ids.yaml'
run "kubectl get clusterspiffeid payment-svc -o jsonpath='{.spec.ttl}'; echo"
for _ in $(seq 60); do tail -1 "$B" | grep -q '"status":200' && break; sleep 1; done
sleep 4; TB=$(awk -v d="$D" '$1>d && /"status":200/{print $1; exit}' "$B")

step "Tóm tắt thời gian"
echo "TTL mới có hiệu lực sau      $((T1-T0)) s"
echo "xoay SVID sau                $((T2-T1)) s kể từ SVID 2 phút đầu tiên"
echo "thu hồi → bị từ chối         $(( $(date -u -d "$D" +%s) - TR )) s"
echo "khôi phục → 200              $(( $(date -u -d "$TB" +%s) - TA )) s"
R0=$(date -u -d "@$T0" +%T); RR=$(date -u -d "@$TR" +%T)
echo "lỗi ở tab B từ lúc đổi TTL tới lúc thu hồi: $(awk -v a="$R0" -v b="$RR" '$1>=a && $1<=b && !/"status":200/' "$B" | wc -l) / $(awk -v a="$R0" -v b="$RR" '$1>=a && $1<=b' "$B" | wc -l) lần gọi"

step "Toàn bộ màn hình tab B (watch_mtls)"; cat "$B"
