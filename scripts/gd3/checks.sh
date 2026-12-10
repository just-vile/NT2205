# Nạp bởi scripts/gd3.sh (dùng ROOT, EVID, RAW, TS, s, kc, py). Đẩy scripts/gd3 + images.lock lên cp-01:~/gd3.
# shellcheck shell=bash

push_gd3() {
  tar -czf - -C "$ROOT/scripts/gd3" attack.py remote.sh -C "$ROOT/services" images.lock \
    | s cp-01 'rm -rf ~/gd3 && mkdir -p ~/gd3 && tar -xzf - -C ~/gd3'
}
remote3() { s cp-01 "bash ~/gd3/remote.sh $(printf '%q ' "$@")"; }

cmd_verify() {
  local out="$EVID/verify-$TS.txt" raw="$RAW/verify-$TS.jsonl" since
  push_gd3
  since="$(date -u +%FT%TZ)"
  remote3 verify > "$raw"
  {
    echo "# GĐ3 — xác thực service-to-service: luồng dương + cấu hình — $(date -u +%FT%TZ)"
    echo; echo "## 1. Image ghim theo digest (services/images.lock) và imageID kubelet báo"
    grep -v '^#' "$ROOT/services/images.lock"
    py - "$raw" <<'PY'
import json, sys
for l in open(sys.argv[1], encoding="utf-8"):
    r = json.loads(l)
    if r.get("kind") == "svid":
        print(f"  {r['service']:12} pod {r['pod']:46} imageID {r['image_id']}")
PY
    echo; echo "## 2. ClusterSPIFFEID payment-svc + entry SPIRE của pod payment-svc đang chạy (selector image = digest)"
    kc get clusterspiffeid payment-svc -o 'jsonpath={.spec.workloadSelectorTemplates}'; echo
    s cp-01 'P=$(kubectl -n shop get pod -l serving.knative.dev/service=payment-svc -o jsonpath="{.items[0].metadata.uid}"); kubectl -n spire-server exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server entry show -socketPath /tmp/spire-server/private/api.sock -selector k8s:pod-uid:$P' | grep -E "SPIFFE ID|Selector" | sed 's/^/  /'
    echo; echo "## 3. SVID của từng service (GET /svid, chỉ dữ liệu công khai)"
    py - "$raw" <<'PY'
import json, sys
for l in open(sys.argv[1], encoding="utf-8"):
    r = json.loads(l)
    if r.get("kind") == "svid":
        print(f"  {r['service']:12} {r['spiffe_id']:46} khớp={r['id_match']} serial {r['serial']} TTL {r['ttl_s']} s "
              f"{r['key']} chain {r['chain_len']} bundle {r['bundle_authorities']}")
PY
    echo; echo "## 4. Luồng dương"
    py - "$raw" <<'PY'
import json, sys
for l in open(sys.argv[1], encoding="utf-8"):
    r = json.loads(l)
    if r.get("id") in ("C-01", "D-01"):
        b = r.get("body") or {}
        p = b.get("payment") or {}
        print(f"{r['id']} ({r['desc']})")
        print(f"   gateway → order-svc: HTTP {r.get('status')}, server {r.get('server_spiffe_id')} serial {r.get('server_serial')},"
              f" {r.get('tls_version')} {r.get('cipher')}")
        print(f"   order-svc → payment-svc: HTTP {b.get('payment_status')}, payment-svc thấy caller={p.get('caller')}"
              f" authn={p.get('authn')} transport_peer={p.get('transport_peer')} user={p.get('user')}")
        print(f"   trace_id {(r.get('traceparent') or '--').split('-')[1]}")
PY
    echo; echo "## 5. Log payment-svc / gateway cho hai luồng trên (sự kiện authn, proxied)"
    remote3 logs "$since" | py -c "
import json,sys
for l in sys.stdin:
    if not l.startswith('{'): continue
    r=json.loads(l)
    if r.get('event') in ('authn','proxied','call','payment_created','route_wake','route_woken'):
        keep={k:r.get(k) for k in ('ts','service','event','decision','reason','caller','authn','listener','transport_peer','route','status','server_spiffe_id','server_serial','tls','trace_id') if r.get(k) is not None}
        print('  ',json.dumps(keep,ensure_ascii=False))"
    echo; echo "## 6. Cấu hình listener (Service, cổng)"
    kc get svc -n shop -l app.kubernetes.io/part-of=nt2205 -o wide
    kc get svc -n edge -l app.kubernetes.io/part-of=nt2205 -o wide
    kc -n shop get ksvc payment-svc
  } 2>&1 | tee "$out"
  echo "Bằng chứng: $out"
}

cmd_negative() {
  local out="$EVID/negative-$TS.txt" raw="$RAW/negative-$TS.jsonl" logs="$RAW/negative-logs-$TS.jsonl" at02="$RAW/at02-$TS.jsonl" since
  push_gd3
  since="$(date -u +%FT%TZ)"
  echo "== luồng dương C-01, D-01 (đối chứng) + test âm Track C + D (khoảng 3 phút: chờ SVID mint hết hạn, phát lại sau 95 s)"
  remote3 verify | grep '"id": "[CD]-01"' > "$raw"
  remote3 negative >> "$raw"
  echo "== AT-02 với image ghim digest"
  remote3 at02 > "$at02"
  remote3 logs "$since" | grep '^{' > "$logs"
  {
    echo "# GĐ3 — test âm Track C (mTLS) + Track D (RFC 9421 qua proxy) — $(date -u +%FT%TZ)"
    echo "# Bảng đầy đủ: evidence/D3_authentication.csv; thô: docs/GD3/evidence/raw/negative-$TS.jsonl, log server: negative-logs-$TS.jsonl"
    echo
    py "$ROOT/scripts/gd3/report.py" "$raw" "$logs" "$at02" "$ROOT/evidence/D3_authentication.csv"
    echo; echo "## Lý do từ chối trong log server (sự kiện authn decision=deny), theo thời gian"
    py - "$logs" <<'PY'
import json, sys
for l in open(sys.argv[1], encoding="utf-8"):
    r = json.loads(l)
    if r.get("event") == "authn" and r.get("decision") == "deny":
        print(f"  {r['ts']} {r['service']:11} {r.get('layer'):8} {r['reason']:26} {(r.get('detail') or '')[:90]}"
              f"{'  peer=' + r['peer_spiffe_id'] if r.get('peer_spiffe_id') else ''}")
PY
  } 2>&1 | tee "$out"
  echo "Bằng chứng: $out"
}

cmd_coldwake() {
  local out="$EVID/coldwake-$TS.txt" raw="$RAW/coldwake-$TS.jsonl"
  push_gd3
  echo "== chờ payment-svc về 0 pod (giữ pod 5 phút sau request cuối qua Kourier), rồi gọi đường trực tiếp"
  s cp-01 'bash ~/gd3/remote.sh coldwake' > "$raw" 2> "$raw.log"
  {
    echo "# GĐ3 — đường mTLS trực tiếp tới payment-svc khi Knative đang ở 0 pod — $(date -u +%FT%TZ)"
    grep -v '^# {' "$raw.log" | sed 's/^# //'
    echo "Sự kiện order-svc:"
    grep '^# {' "$raw.log" | sed 's/^# //' | py -c "
import json,sys
for l in sys.stdin:
    r=json.loads(l); print('  ', {k:r.get(k) for k in ('ts','event','route','attempt','status','ms','error','server_serial') if r.get(k) is not None})"
    py - "$raw" <<'PY'
import json, sys
for l in open(sys.argv[1], encoding="utf-8"):
    r = json.loads(l); b = r.get("body") or {}; p = b.get("payment") or {}
    print(f"{r['id']}: HTTP {r.get('status')} sau {r.get('ms')} ms; payment HTTP {b.get('payment_status')}, authn={p.get('authn')},"
          f" served_by={p.get('served_by')}; lỗi={b.get('payment_error')}")
    print("KẾT LUẬN:", "ĐẠT" if r.get("status") == 201 and b.get("payment_status") == 201 else "KHÔNG ĐẠT")
PY
  } 2>&1 | tee "$out"
  rm -f "$raw.log"
  echo "Bằng chứng: $out"
}

cmd_rotation() {
  # SVID xoay ở ~1/2 TTL (≈ 28 phút sau khi cấp). Bằng chứng: svid_rotated + tls_context_reloaded trong CÙNG
  # tiến trình (restartCount 0), rồi một luồng mới cho thấy peer trình serial mới.
  local out="$EVID/rotation-$TS.txt" raw="$RAW/rotation-$TS.jsonl"
  push_gd3
  remote3 verify > "$RAW/rotation-verify-$TS.jsonl"
  s cp-01 'for x in shop:order-svc shop:report-svc edge:gateway; do ns=${x%%:*}; for p in $(kubectl -n $ns get pod -l app.kubernetes.io/name=${x#*:} -o name); do kubectl -n $ns logs $p -c app | grep -E "\"event\": \"(identity_ok|svid_rotated|tls_context_reloaded|authn|call)\""; done; done; for p in $(kubectl -n shop get pod -l serving.knative.dev/service=payment-svc -o name); do kubectl -n shop logs $p -c app | grep -E "\"event\": \"(identity_ok|svid_rotated|tls_context_reloaded|authn)\""; done' > "$raw"
  {
    echo "# GĐ3 — tự nạp lại SVID khi xoay vòng (không khởi động lại tiến trình) — $(date -u +%FT%TZ)"
    kc get pods -n shop -o 'custom-columns=POD:.metadata.name,START:.status.startTime,RESTARTS:.status.containerStatuses[*].restartCount' | grep -v gd3-
    kc get pods -n edge -o 'custom-columns=POD:.metadata.name,START:.status.startTime,RESTARTS:.status.containerStatuses[*].restartCount'
    py - "$raw" "$RAW/rotation-verify-$TS.jsonl" <<'PY'
import json, sys
ev = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8") if l.startswith("{")]
ver = [json.loads(l) for l in open(sys.argv[2], encoding="utf-8") if l.startswith("{")]
by = {}
for e in ev:
    by.setdefault((e["service"], e["pod"]), []).append(e)
for (svc, pod), es in sorted(by.items()):
    rot = [e for e in es if e["event"] == "svid_rotated"]
    rel = [e for e in es if e["event"] == "tls_context_reloaded"]
    first = next((e for e in es if e["event"] == "identity_ok"), {})
    print(f"\n{svc} / {pod}: SVID đầu {first.get('serial')} lúc {first.get('ts')}; {len(rot)} lần xoay, {len(rel)} lần nạp lại SSLContext server")
    for e in rot:
        print(f"  {e['ts']} svid_rotated  {e['prev_serial']} → {e['serial']}  ({e['rotation_frac_ttl']*100:.1f}% TTL)")
    for e in rel:
        print(f"  {e['ts']} tls_context_reloaded  server cert {e['prev_serial']} → {e['serial']} (generation {e['generation']})")
# peer serial mà phía bên kia thấy theo thời gian
print("\nSerial peer quan sát được ở phía bên kia (không có restart ở giữa):")
for e in ev:
    if e["event"] == "authn" and e["service"] == "payment-svc" and e.get("decision") == "allow" and e.get("transport_serial"):
        print(f"  {e['ts']} payment-svc thấy order-svc trình serial {e['transport_serial']} (authn {e.get('authn')})")
    if e["event"] == "call" and e["service"] == "order-svc":
        print(f"  {e['ts']} order-svc gọi {e['route']}: server {e.get('server_spiffe_id')} serial {e.get('server_serial')}, order-svc dùng serial {e.get('local_serial')}")
for r in ver:
    if r.get("id") == "C-01":
        print(f"\nLuồng mới (C-01) lúc kiểm: gateway thấy order-svc serial {r.get('server_serial')}; HTTP {r.get('status')}")
PY
  } 2>&1 | tee "$out"
  echo "Bằng chứng: $out"
}
