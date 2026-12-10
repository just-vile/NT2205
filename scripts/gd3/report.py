"""Ghép kết quả test (JSON lines từ remote.sh) với log server → evidence/D3_authentication.csv + bản tóm tắt.

  python report.py <cases.jsonl> <logs.jsonl> <at02.jsonl> <csv_out> [<prev_csv>]

Lý do phía server lấy từ sự kiện `authn` (decision=deny) của service đích:
  * đường qua proxy (httpsig): khớp theo trace_id (traceparent của request đã ký, không đổi khi proxy chuyển);
  * TLS: sự kiện layer=tls của service đích trong khoảng [t_start − 1 s, t_end + 1 s] của ca đó;
  * ca phía client (C-03): lý do do trustkit của client báo.
Một ca ĐẠT khi quyết định thực tế = mong đợi và mã lý do thực tế = mã lý do mong đợi.
"""
import csv
import json
import sys
from datetime import datetime

cases_f, logs_f, at02_f, out_csv = sys.argv[1:5]


def load(path):
    try:
        return [json.loads(l) for l in open(path, encoding="utf-8") if l.startswith("{")]
    except FileNotFoundError:
        return []


def ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


cases, logs, at02 = load(cases_f), load(logs_f), load(at02_f)
authn = [e for e in logs if e.get("event") == "authn"]
SVC = {"payment-svc": "payment-svc", "order-svc": "order-svc", "gateway": "gateway", "report-svc": "report-svc"}

rows = []
for c in cases:
    target_svc = next((v for k, v in SVC.items() if c.get("target", "").startswith(k)), "payment-svc")
    srv = None
    accepted = c.get("result") == "accepted" or (c.get("status") or 0) in (200, 201)
    # Cửa sổ của chính ca này: pod tấn công và service đích cùng node (wk-01) nên cùng đồng hồ. Phát lại dùng lại
    # trace_id của request gốc, nên khớp cả trace_id lẫn thời gian.
    lo, hi = (c["t_start"] - 0.2, c["t_end"] + 0.5) if c.get("t_start") else (0, 1e12)
    want = "allow" if accepted else "deny"
    if c.get("layer") == "httpsig" and c.get("trace_id"):
        cand = [e for e in authn if e.get("trace_id") == c["trace_id"] and e["service"] == "payment-svc"
                and lo <= ts(e["ts"]) <= hi]
        srv = next((e for e in cand if e.get("decision") == want), cand[0] if cand else None)
    elif c.get("layer") == "tls" and c.get("t_start"):
        cand = sorted((e for e in authn if e["service"] == target_svc and lo <= ts(e["ts"]) <= hi),
                      key=lambda e: ts(e["ts"]))
        srv = next((e for e in cand if e.get("decision") == want), None)
    if not c.get("client_reason") and isinstance(c.get("client_check"), dict) \
            and c["client_check"].get("decision") == "deny":
        c["client_reason"] = c["client_check"].get("reason")
    if c["id"] in ("C-01", "D-01"):
        pay = (c.get("body") or {}).get("payment") or {}
        accepted = c.get("status") == 201 and (c.get("body") or {}).get("payment_status") == 201
        reason = "ok" if accepted else pay.get("reason", "error")
        srv = next((e for e in authn if e.get("trace_id") and c.get("traceparent") and
                    e["trace_id"] == c["traceparent"].split("-")[1] and e["service"] == "payment-svc"), None)
    elif accepted:
        reason = "ok"
    else:
        reason = (srv or {}).get("reason") or c.get("reason") or c.get("client_reason") or "rejected"
    rows.append({
        "id": c["id"], "attack": c.get("at") or "", "track": c.get("track"), "layer": c.get("layer"),
        "attacker": c.get("attacker"), "target": c.get("target"), "scenario": c.get("desc"),
        "expected_decision": c.get("expected_decision"), "expected_reason": c.get("expected_reason"),
        "actual_decision": "allow" if accepted else "deny", "actual_reason": reason,
        "http_status": c.get("status") if c.get("status") is not None else "",
        "server_log_service": (srv or {}).get("service", ""), "server_log_reason": (srv or {}).get("reason", ""),
        "server_log_detail": ((srv or {}).get("detail") or (srv or {}).get("authn") or "")[:160],
        "server_log_peer": (srv or {}).get("peer_spiffe_id") or (srv or {}).get("caller") or "",
        "client_reason": c.get("client_reason") or "", "trace_id": c.get("trace_id") or "",
        "ts": (srv or {}).get("ts", ""),
    })

for r in at02:  # AT-02 (Track B, lặp lại với image ghim digest)
    wrong = "wrong" in r.get("pod", "")
    rows.append({
        "id": "C-12" if wrong else "C-13", "attack": "AT-02" if wrong else "đối chứng AT-02", "track": "B",
        "layer": "attestation",
        "attacker": f"pod ns shop + SA payment-svc + nhãn payment-svc, image {'report-svc' if wrong else 'payment-svc'}",
        "target": "SPIRE Agent (Workload API)",
        "scenario": "Selector k8s:container-image ghim digest payment-svc", "expected_decision": "deny" if wrong else "allow",
        "expected_reason": "no_identity_issued" if wrong else "ok",
        "actual_decision": "allow" if r.get("result") == "svid" else "deny",
        "actual_reason": "ok" if r.get("result") == "svid" else
        ("no_identity_issued" if "no identity issued" in (r.get("error") or "").lower() or "no x.509-svid" in
         (r.get("error") or "").lower() else r.get("error", "")[:60]),
        "http_status": "", "server_log_service": "", "server_log_reason": "", "server_log_detail": r.get("image_id", ""),
        "server_log_peer": r.get("spiffe_id", ""), "client_reason": "", "trace_id": "", "ts": "",
    })

for r in rows:
    r["pass"] = "PASS" if (r["actual_decision"] == r["expected_decision"] and
                           r["actual_reason"] == r["expected_reason"]) else "FAIL"
rows.sort(key=lambda r: (r["id"][0], int(r["id"].split("-")[1])))
with open(out_csv, "w", newline="", encoding="utf-8-sig") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
    w.writeheader()
    w.writerows(rows)

ok = sum(r["pass"] == "PASS" for r in rows)
print(f"{'ID':5} {'AT':16} {'EXPECTED':32} {'ACTUAL':32} {'HTTP':4} {'SERVER LOG':26} KQ")
for r in rows:
    print(f"{r['id']:5} {r['attack'][:16]:16} {r['expected_decision'] + ' ' + r['expected_reason']:32} "
          f"{r['actual_decision'] + ' ' + r['actual_reason']:32} {str(r['http_status']):4} "
          f"{(r['server_log_service'] + ':' + r['server_log_reason']) if r['server_log_reason'] else '':26} {r['pass']}")
print(f"\n{ok}/{len(rows)} ca đạt (quyết định và mã lý do khớp mong đợi).")
sys.exit(0 if ok == len(rows) else 1)
