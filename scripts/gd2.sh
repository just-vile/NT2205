#!/usr/bin/env bash
# GĐ2 — identity plane: kiểm tra và đo (Track A, B). Chạy trên laptop (Git Bash), nói chuyện với cụm qua ssh cp-01.
#
#   bash scripts/gd2.sh image            # build svid-probe (+ biến thể "alt" cho test âm), nạp vào containerd wk-01/wk-02
#   bash scripts/gd2.sh verify           # SPIRE, agent, entry, SPIFFE ID từng service, chain 4 tầng, bundle, OIDC + JWT-SVID
#   bash scripts/gd2.sh track-a          # order-svc 5 replica trên 2 node: cùng SPIFFE ID, khác IP/serial
#   bash scripts/gd2.sh negative         # pod rogue / nhãn giả / sai service account / sai image: không nhận SVID
#   bash scripts/gd2.sh latency [N]      # Track B: xóa pod N lần (order-svc wk-01, sts wk-02), đo thời gian cấp SVID
#   bash scripts/gd2.sh coldstart [N]    # Track B: Knative payment-svc scale-to-zero → request → SVID mới
#   bash scripts/gd2.sh warm <phút>      # giữ payment-svc ≥1 pod (gọi mỗi 20 s) để quan sát xoay vòng trên Knative
#   bash scripts/gd2.sh rotation         # gom sự kiện svid_rotated của mọi probe đang chạy
#   bash scripts/gd2.sh csv              # evidence/D2_credential_lifecycle.csv + tóm tắt thống kê
#
# Bằng chứng thô (JSON lines) ở docs/GD2/evidence/raw/, bản đọc được ở docs/GD2/evidence/*.txt.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SSH_CFG="$ROOT/infra/ssh_config"
EVID="$ROOT/docs/GD2/evidence"; RAW="$EVID/raw"
IMG=dev.local/nt2205/svid-probe:gd2
ALT=dev.local/nt2205/svid-probe:gd2-alt
mkdir -p "$RAW"
TS="$(date -u +%Y%m%dT%H%M%SZ)"

s() { local n=$1; shift; ssh -F "$SSH_CFG" -o BatchMode=yes -o ConnectTimeout=15 -o ConnectionAttempts=3 -o ServerAliveInterval=20 "$n" "$@"; }
kc() { s cp-01 "kubectl $(printf '%q ' "$@")"; }
remote() { s cp-01 "bash -s -- $(printf '%q ' "$@")" < "$ROOT/scripts/gd2/remote.sh"; }
py() { python -I -X utf8 "$@"; }
spire_server() { kc -n spire-server exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server "$@" -socketPath /tmp/spire-server/private/api.sock; }
probe_get() { kc -n "$1" exec "$2" -c app -- python -c "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:8080$3').read().decode())"; }

cmd_image() {
  echo "== build $IMG"
  docker build -q -t "$IMG" "$ROOT/services/svid-probe"
  # Biến thể cùng mã nhưng khác digest (thêm một nhãn): dùng cho test "đúng service account, sai image".
  printf 'FROM %s\nLABEL nt2205.lab/variant="alt-not-approved"\n' "$IMG" | docker build -q -t "$ALT" -
  for n in wk-01 wk-02; do
    echo "== nạp vào containerd của $n"
    docker save "$IMG" "$ALT" | gzip -1 | s "$n" 'gunzip | sudo k3s ctr -n k8s.io images import - >/dev/null && sudo k3s crictl images | grep svid-probe'
  done
  local id; id="$(docker image inspect "$IMG" --format '{{.Id}}')"
  echo "image ID $IMG: $id"
  echo "image ID $ALT: $(docker image inspect "$ALT" --format '{{.Id}}')"
  if grep -q "k8s:container-image:$id" "$ROOT/platform/identities/cluster-spiffe-ids.yaml"; then
    echo "ClusterSPIFFEID payment-svc ghim đúng image ID này."
  else
    echo "CẢNH BÁO: ClusterSPIFFEID payment-svc chưa ghim $id — cập nhật platform/identities/cluster-spiffe-ids.yaml (+ registry.yaml) rồi make deploy spire" >&2
  fi
}

cmd_verify() {
  local out="$EVID/identity-verify-$TS.txt" tmp; tmp="$(mktemp -d)"
  {
    echo "# GĐ2 — identity plane verify — $(date -u +%FT%TZ)"
    echo; echo "## 1. Thành phần SPIRE (Helm)"
    s cp-01 'helm list -n spire-server; kubectl get pods -n spire-server -o wide; kubectl get pods -n spire-system -o wide'
    echo; echo "## 2. Cấu hình SPIRE Server đang chạy (trích)"
    kc -n spire-server get configmap spire-server -o jsonpath='{.data.server\.conf}' | py -c "
import json,sys; c=json.load(sys.stdin); s=c['server']
for k in ['trust_domain','ca_key_type','jwt_key_type','ca_ttl','default_x509_svid_ttl','default_jwt_svid_ttl','agent_ttl','jwt_issuer','audit_log_enabled']: print(f'  {k:22} = {s.get(k)}')
p=c['plugins']
for t in ['KeyManager','NodeAttestor','UpstreamAuthority','DataStore','BundlePublisher']:
    for e in p.get(t,[]):
        for name,v in e.items():
            d=dict(v.get('plugin_data') or {})
            d.pop('connection_string',None)
            print(f'  {t:18} {name}: {json.dumps(d,ensure_ascii=False)[:260]}')"
    echo; echo "## 3. Agent đã attest (k8s_psat) — mỗi node một agent ID"
    spire_server agent list
    kc get nodes -o 'custom-columns=NODE:.metadata.name,UID:.metadata.uid'
    echo; echo "## 4. ClusterSPIFFEID và entry do controller manager tạo (không entry nào tạo bằng tay)"
    kc get clusterspiffeids -o 'custom-columns=NAME:.metadata.name,ID:.spec.spiffeIDTemplate,PODS:.status.stats.podsSelected,ENTRIES:.status.stats.entriesToSet,FAIL:.status.stats.entryFailures'
    spire_server entry show -output json > "$tmp/entries.json"
    py - "$tmp/entries.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
es=d.get("entries",d)
print(f"Tổng số entry: {len(es)}")
for e in sorted(es,key=lambda e:e["spiffe_id"]["path"]):
    sid=f'spiffe://{e["spiffe_id"]["trust_domain"]}{e["spiffe_id"]["path"]}'
    sel=", ".join(f'{x["type"]}:{x["value"]}' for x in e["selectors"])
    par=e["parent_id"]["path"].rsplit("/",1)[-1][:8]
    print(f'  {sid:48} x509_ttl={e.get("x509_svid_ttl")} jwt_ttl={e.get("jwt_svid_ttl")} hint={e.get("hint")} parent=…{par}\n      selectors: {sel}')
PY
    echo; echo "## 5. Mỗi service in ra SPIFFE ID của mình (GET /svid của probe)"
    printf '%-12s %-10s %-6s %-46s %-5s %-34s %s\n' SERVICE NS NODE SPIFFE_ID MATCH SERIAL NOT_AFTER
    for x in shop:order-svc shop:payment-svc shop:report-svc security:sts edge:gateway; do
      local ns=${x%%:*} svc=${x#*:} pod
      if [[ $svc == payment-svc ]]; then
        s cp-01 'curl -s -m 30 -o /dev/null -H "Host: payment-svc.shop.example" http://$(kubectl -n knative-serving get svc kourier-internal -o jsonpath={.spec.clusterIP})/svid' || true
        pod=$(kc -n shop get pod -l serving.knative.dev/service=payment-svc -o 'jsonpath={.items[0].metadata.name}')
      else
        pod=$(kc -n "$ns" get pod -l "app.kubernetes.io/name=$svc" -o 'jsonpath={.items[0].metadata.name}')
      fi
      probe_get "$ns" "$pod" /svid | py -c "
import json,sys; d=json.load(sys.stdin)
print(f\"{d['service']:12} {d['namespace']:10} {d['node']:6} {d['spiffe_id']:46} {str(d['id_match']):5} {d['serial']:34} {d['not_after']}\")"
    done
    echo; echo "## 6. Chuỗi Root offline → Vault pki_int → CA SPIRE → X.509-SVID (order-svc)"
    local p; p=$(kc -n shop get pod -l app.kubernetes.io/name=order-svc -o 'jsonpath={.items[0].metadata.name}')
    probe_get shop "$p" /chain.pem > "$tmp/chain.pem"
    py - "$tmp" <<'PY'
import re,sys
d=sys.argv[1]; pems=re.findall(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----\n?',open(d+"/chain.pem").read(),re.S)
for n,pem in zip(["svid","spire-ca","vault-int"],pems): open(f"{d}/{n}.pem","w").write(pem)
print(f"chain từ Workload API: {len(pems)} chứng chỉ (leaf, CA SPIRE, Intermediate Vault); Root không nằm trong chain mà trong bundle")
PY
    (cd "$tmp" && for c in vault-int spire-ca svid; do
      echo "-- $c"; openssl x509 -in $c.pem -noout -subject -issuer -serial -dates
      openssl x509 -in $c.pem -noout -text | grep -E "Public-Key|ASN1 OID|Signature Algorithm" | sort -u | sed 's/^ */   /'
      openssl x509 -in $c.pem -noout -ext basicConstraints,keyUsage,extendedKeyUsage,nameConstraints,subjectAltName 2>/dev/null | sed 's/^/   /'
    done)
    echo "\$ openssl verify -x509_strict -CAfile pki/certs/root-ca.crt -untrusted vault-int.pem -untrusted spire-ca.pem svid.pem"
    openssl verify -x509_strict -CAfile "$ROOT/pki/certs/root-ca.crt" -untrusted "$tmp/vault-int.pem" -untrusted "$tmp/spire-ca.pem" "$tmp/svid.pem"
    echo "Intermediate trong chain trùng bản Root đã ký (pki/certs/vault-intermediate.crt): $(cmp -s <(openssl x509 -in "$tmp/vault-int.pem" -outform DER) <(openssl x509 -in "$ROOT/pki/certs/vault-intermediate.crt" -outform DER) && echo có || echo KHÔNG)"
    echo "Thử: bỏ Intermediate Vault khỏi chain (phải thất bại):"
    openssl verify -x509_strict -CAfile "$ROOT/pki/certs/root-ca.crt" -untrusted "$tmp/spire-ca.pem" "$tmp/svid.pem" 2>&1 | tail -2 || true
    echo; echo "## 7. Trust bundle nt2205.lab (Workload API + ConfigMap spire-bundle) = Root CA offline"
    probe_get shop "$p" /bundle.pem > "$tmp/bundle.pem"
    echo "bundle Workload API: $(grep -c 'BEGIN CERT' "$tmp/bundle.pem") CA; SHA-256: $(openssl x509 -in "$tmp/bundle.pem" -noout -fingerprint -sha256 | cut -d= -f2)"
    echo "Root CA offline     : SHA-256: $(openssl x509 -in "$ROOT/pki/certs/root-ca.crt" -noout -fingerprint -sha256 | cut -d= -f2)"
    kc -n spire-system get configmap spire-bundle -o 'jsonpath={.data.bundle\.spiffe}' | py -c "
import json,sys; b=json.load(sys.stdin)
print('ConfigMap spire-bundle:', ', '.join(f\"{k.get('use')}/{k.get('kty')}/{k.get('crv')}\" for k in b['keys']), '| refresh_hint', b.get('spiffe_refresh_hint'))"
    echo; echo "## 8. OIDC Discovery Provider + JWT-SVID (xác minh như Vault JWT auth sẽ làm ở GĐ5)"
    kc -n shop exec -i "$p" -c app -- python - "spiffe://nt2205.lab/ns/shop/sa/payment-svc" < "$ROOT/scripts/gd2/oidc_check.py" 2>/dev/null
    echo; echo "## 9. Vault: đường SPIRE → Vault (TLS 1.3, Kubernetes auth, policy chỉ sign-intermediate)"
    kc -n spire-server get secret vault-ca -o 'jsonpath={.data.ca\.crt}' | base64 -d | openssl x509 -noout -subject 2>/dev/null | sed 's/^/vault-ca (SPIRE dùng để kiểm chứng chỉ Vault): /'
    s cp-01 'kubectl -n spire-server logs spire-server-0 -c spire-server | grep -E "X509 CA (prepared|activated)" | tail -2 | cut -c1-330'
    echo "Listener Vault nhìn từ trong cụm:"
    s cp-01 'bash -s' < "$ROOT/scripts/gd2/vault_tls_probe.sh" | sed 's/^/  /'
    # Token tạo bằng TokenRequest và dùng ngay trên cp-01 (stdin của kubectl exec), không đi qua laptop.
    vault_scope() { s cp-01 "S=\$(cat); kubectl -n spire-server create token $1 --duration 10m $2 | kubectl -n security exec -i vault-0 -- sh -c \"\$S\"" < "$ROOT/scripts/gd2/vault_scope.sh"; }
    echo "Token SA spire-server mới (TokenRequest, audience vault, 10 phút) đăng nhập Vault rồi thử việc ngoài phạm vi (phải 403):"
    vault_scope spire-server "--audience vault"
    echo "Token SA spire-server với audience mặc định của API server (không phải vault):"
    vault_scope spire-server ""
    echo "Token của service account khác (spire-server/default, audience vault):"
    vault_scope default "--audience vault"
    echo; echo "## 10. Knative: feature flag CSI + volume của payment-svc"
    kc -n knative-serving get configmap config-features -o 'jsonpath={.data}' | py -c "import json,sys; d=json.load(sys.stdin); [print(f'  {k}: {v}') for k,v in d.items() if k.startswith('kubernetes.podspec-') and v=='enabled']"
    kc -n shop get ksvc payment-svc -o 'jsonpath={.spec.template.spec.volumes}'; echo
    echo; echo "## 11. Pod Security Admission"
    kc get ns spire-server spire-system shop edge security rogue -o 'custom-columns=NS:.metadata.name,ENFORCE:.metadata.labels.pod-security\.kubernetes\.io/enforce'
  } 2>&1 | tee "$out"
  rm -rf "$tmp"
  echo "Bằng chứng: $out"
}

cmd_track_a() {
  local out="$EVID/track-a-$TS.txt" raw="$RAW/track-a-$TS.jsonl"
  {
    echo "# GĐ2 Track A — cùng SPIFFE ID trên nhiều instance/node — $(date -u +%FT%TZ)"
    echo "order-svc: scale 5 replica, tạm cho phép lên wk-02 (toleration + topologySpread) chỉ cho thí nghiệm này."
    kc -n shop patch deployment order-svc --type=strategic -p '{"spec":{"replicas":5,"template":{"spec":{"nodeSelector":null,"tolerations":[{"key":"nt2205.lab/role","operator":"Equal","value":"security","effect":"NoSchedule"}],"topologySpreadConstraints":[{"maxSkew":1,"topologyKey":"kubernetes.io/hostname","whenUnsatisfiable":"DoNotSchedule","labelSelector":{"matchLabels":{"app.kubernetes.io/name":"order-svc"}}}],"affinity":{"nodeAffinity":{"requiredDuringSchedulingIgnoredDuringExecution":{"nodeSelectorTerms":[{"matchExpressions":[{"key":"nt2205.lab/role","operator":"In","values":["app","security"]}]}]}}}}}}}' >/dev/null
    kc -n shop rollout status deployment/order-svc --timeout=5m
    remote pods-svid shop app.kubernetes.io/name=order-svc track_a 5 | grep '^{' > "$raw"
    py - "$raw" <<'PY'
import json,sys
rs=[json.loads(l) for l in open(sys.argv[1],encoding="utf8")]
print(f"{'POD':28} {'NODE':6} {'POD_IP':12} {'SPIFFE_ID':44} {'SERIAL':34} FETCH_ms")
for r in rs: print(f"{r['pod']:28} {r['node']:6} {r['pod_ip']:12} {r['spiffe_id']:44} {r['serial']:34} {r.get('svid_fetch_ms')}")
ids={r['spiffe_id'] for r in rs}; nodes={r['node'] for r in rs}; ips={r['pod_ip'] for r in rs}; serials={r['serial'] for r in rs}
print(f"\n{len(rs)} pod, {len(nodes)} node {sorted(nodes)}, {len(ips)} IP khác nhau, {len(serials)} serial khác nhau, {len(ids)} SPIFFE ID: {sorted(ids)}")
print("KẾT LUẬN:", "ĐẠT — danh tính gắn với service (ns+sa), không với IP/node; mỗi instance có cặp khóa/serial riêng"
      if len(ids)==1 and len(nodes)>=2 and len(serials)==len(rs)==len(ips) else "KHÔNG ĐẠT")
PY
    echo; echo "Trả order-svc về cấu hình gốc (1 replica, chỉ wk-01):"
    (cd "$ROOT" && tar -czf - services/svid-probe/k8s) | s cp-01 'tar -xzf - -C ~/nt2205 && kubectl -n shop patch deployment order-svc --type=json -p "[{\"op\":\"remove\",\"path\":\"/spec/template/spec/tolerations\"},{\"op\":\"remove\",\"path\":\"/spec/template/spec/topologySpreadConstraints\"},{\"op\":\"remove\",\"path\":\"/spec/template/spec/affinity\"}]" >/dev/null; kubectl apply -f ~/nt2205/services/svid-probe/k8s/probes.yaml >/dev/null; kubectl -n shop rollout status deployment/order-svc --timeout=5m'
    kc -n shop get pods -l app.kubernetes.io/name=order-svc -o wide
  } 2>&1 | tee "$out"
  echo "Bằng chứng: $out"
}

cmd_negative() {
  local out="$EVID/negative-$TS.txt" raw="$RAW/negative-$TS.jsonl"
  : > "$raw"
  {
    echo "# GĐ2 — pod không được cấp SVID (Track A: pod lạ; tiền đề AT-01/AT-02) — $(date -u +%FT%TZ)"
    echo "Mỗi pod mount đúng socket Workload API (SPIFFE CSI) và gọi FetchX509SVID trong 25 s."
    #            tên pod              ns     service account  nhãn app.kubernetes.io/name  image  node
    local cases=(
      "rogue-csi           rogue  default      order-svc    $IMG  app   pod lạ trong ns rogue (cùng subnet/node), giả nhãn order-svc"
      "shop-default-sa     shop   default      order-svc    $IMG  app   ns shop, nhãn order-svc nhưng SA default"
      "shop-fake-label     shop   report-svc   order-svc    $IMG  app   SA report-svc giả nhãn order-svc (đòi ID order-svc)"
      "pay-wrong-image     shop   payment-svc  payment-svc  $ALT  app   đúng ns+SA+nhãn payment-svc nhưng image khác digest (AT-02)"
      "pay-right-image     shop   payment-svc  payment-svc  $IMG  app   đối chứng dương: đúng ns+SA+nhãn+image → phải có SVID"
    )
    printf '%-17s %-6s %-12s %-12s %-16s %-8s %s\n' POD NS SA LABEL IMAGE KẾT_QUẢ "LỖI / SPIFFE ID"
    for c in "${cases[@]}"; do
      read -r name ns sa label image role desc <<<"$c"
      remote fetch-test "$name" "$ns" "$sa" "$label" "$image" "$role" negative 2>/dev/null | grep '^{' | tee -a "$raw" | py -c "
import json,sys; r=json.load(sys.stdin)
print(f\"{r['pod']:17} {r['namespace']:6} {r['service_account']:12} {r['label']:12} {r['image'].split('/')[-1]:18} {r['result']:8} {r.get('spiffe_id') or r.get('error','')[:60]}\")
print(f\"                  image_id {r.get('image_id')}\")
for e in r.get('spire_entries_for_pod') or [{'spiffe_id':'(none - no entry for this pod)','selectors':[]}]:
    print(f\"                  entry {e['spiffe_id']}  selectors {', '.join(x for x in e['selectors'] if not x.startswith('k8s:pod-uid'))}\")"
      echo "                  ↳ $desc"
    done
    echo; echo "## Log SPIRE Agent (wk-01) trong thời gian test: số lần 'No identity issued' theo tiến trình gọi (pid)"
    s cp-01 'kubectl -n spire-system logs $(kubectl -n spire-system get pod -l app.kubernetes.io/name=agent --field-selector spec.nodeName=wk-01 -o name) --since=15m | grep "No identity issued" > /tmp/noid.log; echo "tổng: $(wc -l < /tmp/noid.log) lần, $(grep -o "pid=[0-9]*" /tmp/noid.log | sort -u | wc -l) tiến trình"; head -1 /tmp/noid.log | cut -c1-220; tail -1 /tmp/noid.log | cut -c1-220' 
  } 2>&1 | tee "$out"
  echo "Bằng chứng: $out"
}

cmd_latency() {
  local n=${1:-10} raw="$RAW/pod-start-$TS.jsonl"
  echo "== Track B: thời gian cấp SVID khi pod khởi động, $n lần mỗi service"
  remote latency shop order-svc "$n" pod_start | grep '^{' | tee "$raw" | py -c "
import json,sys
for l in sys.stdin: r=json.loads(l); print(r['service'],r['node'],r['run'],'fetch_ms',r.get('svid_fetch_ms'),'proc_ms',r.get('proc_to_svid_ms'),'attempts',r.get('attempts'))"
  remote latency security sts "$n" pod_start | grep '^{' | tee -a "$raw" | py -c "
import json,sys
for l in sys.stdin: r=json.loads(l); print(r['service'],r['node'],r['run'],'fetch_ms',r.get('svid_fetch_ms'),'proc_ms',r.get('proc_to_svid_ms'),'attempts',r.get('attempts'))"
  echo "Thô: $raw"
}

cmd_coldstart() {
  # Chạy tách khỏi phiên SSH (nohup trên cp-01): mỗi vòng ~4 phút, phiên SSH dài dễ rớt qua WARP.
  local n=${1:-8} raw="$RAW/knative-cold-$TS.jsonl"
  echo "== Track B: cold start Knative payment-svc ($n lần; mỗi lần chờ scale-to-zero + pod cũ kết thúc, ~4 phút)"
  s cp-01 'cat > ~/gd2-remote.sh' < "$ROOT/scripts/gd2/remote.sh"
  s cp-01 "rm -f ~/gd2-cold.jsonl ~/gd2-cold.log; nohup bash -c 'bash ~/gd2-remote.sh coldstart $n > ~/gd2-cold.jsonl 2> ~/gd2-cold.log; echo DONE >> ~/gd2-cold.log' >/dev/null 2>&1 &"
  until s cp-01 'grep -q DONE ~/gd2-cold.log 2>/dev/null'; do sleep 30; done
  s cp-01 'cat ~/gd2-cold.jsonl' | grep '^{' > "$raw"
  py -c "
import json,sys
for l in open(sys.argv[1],encoding='utf8'): r=json.loads(l); print(r['run'],r['pod'],'http',r.get('http_code'),'req_s',r.get('request_total_s'),'fetch_ms',r.get('svid_fetch_ms'),'proc_ms',r.get('proc_to_svid_ms'),'attempts',r.get('attempts'))" "$raw"
  echo "Thô: $raw"
}

cmd_warm() {
  local min=${1:-70}
  echo "== giữ payment-svc ấm $min phút (nohup trên cp-01, log ~/gd2-warm.log)"
  s cp-01 "nohup bash -c 'ip=\$(kubectl -n knative-serving get svc kourier-internal -o jsonpath={.spec.clusterIP}); end=\$((\$(date +%s)+$min*60)); while [ \$(date +%s) -lt \$end ]; do curl -s -m 10 -o /dev/null -w \"%{http_code} \" -H \"Host: payment-svc.shop.example\" http://\$ip/healthz; sleep 20; done' > ~/gd2-warm.log 2>&1 &"
}

cmd_rotation() {
  local raw="$RAW/rotation-$TS.jsonl" out="$EVID/rotation-$TS.txt"
  s cp-01 'for x in shop:order-svc shop:report-svc edge:gateway security:sts; do ns=${x%%:*}; for p in $(kubectl -n $ns get pod -l app.kubernetes.io/name=${x#*:} -o name); do kubectl -n $ns logs $p -c app | grep -E "\"event\": \"(svid_issued|svid_rotated|bundle_updated)\""; done; done
           for p in $(kubectl -n shop get pod -l serving.knative.dev/service=payment-svc -o name); do kubectl -n shop logs $p -c app | grep -E "\"event\": \"(svid_issued|svid_rotated|bundle_updated)\""; done' \
    | py -c "
import json,sys
for l in sys.stdin:
    r=json.loads(l); r['scenario']='rotation'; print(json.dumps(r,ensure_ascii=False))" > "$raw"
  {
    echo "# GĐ2 Track B — xoay vòng X.509-SVID (TTL 1 h, Agent xoay ở 1/2 TTL) — $(date -u +%FT%TZ)"
    py - "$raw" <<'PY'
import json,sys
rs=[json.loads(l) for l in open(sys.argv[1],encoding="utf8")]
by={}
for r in rs: by.setdefault((r["service"],r["pod"]),[]).append(r)
for (svc,pod),ev in sorted(by.items()):
    print(f"\n{svc} / {pod} ({ev[0]['node']})")
    for e in ev:
        if e["event"]=="svid_issued":
            print(f"  {e['ts']}  cấp lần đầu  serial {e['serial']}  nb {e['not_before']}  na {e['not_after']}")
        elif e["event"]=="svid_rotated":
            print(f"  {e['ts']}  xoay #{e['rotation_no']}   serial {e['prev_serial']} → {e['serial']}  sau nb {e['rotation_after_nb_s']} s"
                  f" ({e['rotation_frac_ttl']*100:.1f}% TTL), còn {e['rotation_before_na_s']} s tới hết hạn; ID {e['spiffe_id']} khớp={e['id_match']}")
        else:
            print(f"  {e['ts']}  bundle đổi: {e.get('bundle_authorities')}")
rot=[r for r in rs if r["event"]=="svid_rotated"]
if rot:
    f=sorted(r["rotation_frac_ttl"] for r in rot)
    print(f"\n{len(rot)} lần xoay trên {len({r['pod'] for r in rot})} pod; tỷ lệ TTL lúc xoay min {f[0]:.3f} / max {f[-1]:.3f};"
          f" mọi serial mới khác serial cũ: {all(r['serial']!=r['prev_serial'] for r in rot)}; mọi ID khớp registry: {all(r['id_match'] for r in rot)}")
PY
  } 2>&1 | tee "$out"
  echo "Bằng chứng: $out (thô: $raw)"
}

cmd_csv() {
  py "$ROOT/scripts/gd2/lifecycle_csv.py" "$RAW" "$ROOT/evidence/D2_credential_lifecycle.csv" | tee "$EVID/d2-summary-$TS.txt"
}

case "${1:-}" in
  image) cmd_image ;;
  verify) cmd_verify ;;
  track-a) cmd_track_a ;;
  negative) cmd_negative ;;
  latency) shift; cmd_latency "$@" ;;
  coldstart) shift; cmd_coldstart "$@" ;;
  warm) shift; cmd_warm "$@" ;;
  rotation) cmd_rotation ;;
  csv) cmd_csv ;;
  *) sed -n '2,14p' "$0"; exit 2 ;;
esac
