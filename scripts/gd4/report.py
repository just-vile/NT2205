"""Ghép kết quả test GĐ4 (JSON lines từ remote.sh) với log 5 service → D4/D5 + tái dựng chuỗi gọi.

  python report.py --cases a.jsonl [b.jsonl ...] --logs la.jsonl [lb.jsonl ...] --d4 D4.csv --d5 D5.csv \
                   --summary out.txt --chain chain.txt

Khớp theo trace_id (W3C traceparent): probe sinh traceparent cho mỗi request; gateway giữ nguyên khi chuyển tiếp,
order-svc chuyển tiếp tới sts (đổi token) và payment-svc. Mỗi quyết định PEP (sự kiện `authz`) và mỗi bước ủy quyền
(`delegation` ở sts / payment-svc, `token_exchange` ở order-svc) mang trace_id → gắn được vào ca test.

Ca ĐẠT: HTTP status thực tế = mong đợi, và mã lý do mong đợi (nếu có) khớp lý do ở body/WWW-Authenticate;
ca phát lại (AT11-10) còn cần lần 2 bị từ chối delegation_jti_replay.
"""
from __future__ import annotations

import argparse
import csv
import json
from collections import defaultdict

ap = argparse.ArgumentParser()
ap.add_argument("--cases", nargs="+", required=True)
ap.add_argument("--logs", nargs="+", required=True)
ap.add_argument("--d4", required=True)
ap.add_argument("--d5", required=True)
ap.add_argument("--summary", required=True)
ap.add_argument("--chain", required=True)
a = ap.parse_args()


def load(paths):
    out = []
    for p in paths:
        try:
            out += [json.loads(l) for l in open(p, encoding="utf-8") if l.startswith("{")]
        except FileNotFoundError:
            pass
    return out


cases, logs = load(a.cases), load(a.logs)
seen, uniq = set(), []
for e in sorted(logs, key=lambda e: e.get("ts", "")):
    k = json.dumps(e, sort_keys=True)
    if k not in seen:
        seen.add(k)
        uniq.append(e)
logs = uniq

# trace_id → ca test (kể cả lần lặp trong repeats)
case_of: dict[str, dict] = {}
for c in cases:
    for t in [c.get("trace_id")] + [r.get("trace_id") for r in c.get("repeats") or []]:
        if t:
            case_of[t] = c
SHORT = {"spiffe://nt2205.lab/ns/shop/sa/order-svc": "order-svc", "spiffe://nt2205.lab/ns/shop/sa/payment-svc": "payment-svc",
         "spiffe://nt2205.lab/ns/shop/sa/report-svc": "report-svc", "spiffe://nt2205.lab/ns/edge/sa/gateway": "gateway",
         "spiffe://nt2205.lab/ns/security/sa/sts": "sts"}


def short(x):
    return SHORT.get(x, x) if isinstance(x, str) else x


def res(r):
    r = r or {}
    return "/".join(str(r.get(k)) for k in ("service", "type", "id") if r.get(k)) or None


def j(x):
    return " ".join(x) if isinstance(x, list) else x


# ---------------------------------------------------------------- pass/fail
def passed(c):
    ok = bool(c.get("pass"))
    if c["id"] == "AT11-10":
        rep = (c.get("repeats") or [{}])[0]
        b = rep.get("body") if isinstance(rep.get("body"), dict) else {}
        ok = ok and rep.get("status") == 401 and b.get("reason") == "delegation_jti_replay"
    return ok


for c in cases:
    c["PASS"] = passed(c)

# ---------------------------------------------------------------- D4: mọi quyết định PEP
D4 = ["ts", "case_id", "attack", "pep_service", "pep_pod", "caller", "caller_serial", "authn", "subject_username",
      "subject", "actor", "tenant", "resource", "action", "token_kind", "scopes", "decision", "reason",
      "policy_version", "rule", "granted_scopes", "pdp_ms", "jti", "trace_id"]
with open(a.d4, "w", encoding="utf-8-sig", newline="") as f:
    w = csv.DictWriter(f, D4)
    w.writeheader()
    for e in logs:
        if e.get("event") != "authz":
            continue
        c = case_of.get(e.get("trace_id")) or ({"id": "(nền: tải JWKS sts)"} if not e.get("trace_id") else {})
        w.writerow({"ts": e["ts"], "case_id": c.get("id"), "attack": c.get("at"), "pep_service": e.get("service"),
                    "pep_pod": e.get("pod"), "caller": short(e.get("caller")), "caller_serial": e.get("caller_serial"),
                    "authn": e.get("authn"), "subject_username": e.get("subject_username"), "subject": e.get("subject"),
                    "actor": short(e.get("actor")), "tenant": e.get("tenant"), "resource": res(e.get("resource")),
                    "action": e.get("action"), "token_kind": e.get("token_kind"), "scopes": j(e.get("scopes")),
                    "decision": e.get("decision"), "reason": e.get("reason"), "policy_version": e.get("policy_version"),
                    "rule": e.get("rule"), "granted_scopes": j(e.get("granted_scopes")), "pdp_ms": e.get("pdp_ms"),
                    "jti": e.get("jti"), "trace_id": e.get("trace_id")})

# ---------------------------------------------------------------- D5: chuỗi ủy quyền
D5 = ["ts", "case_id", "attack", "service", "step", "decision", "reason", "caller", "caller_serial", "subject_username",
      "subject", "actor", "audience", "requested_scope", "granted_scope", "tenant", "jti", "kid", "key_version",
      "cnf_x5t", "presenter_x5t", "ttl_s", "policy_version", "http_status", "trace_id"]
with open(a.d5, "w", encoding="utf-8-sig", newline="") as f:
    w = csv.DictWriter(f, D5)
    w.writeheader()
    for e in logs:
        ev = e.get("event")
        if ev not in ("delegation", "token_exchange", "token"):
            continue
        c = case_of.get(e.get("trace_id"), {})
        step = e.get("step") or {"token_exchange": "request", "token": "user_token"}.get(ev, "exchange")
        if ev == "delegation" and e.get("service") == "sts":
            step = "exchange"
        dec = e.get("decision") or ("allow" if e.get("status") == 200 else "deny")
        w.writerow({"ts": e["ts"], "case_id": c.get("id"), "attack": c.get("at"), "service": e.get("service"),
                    "step": step, "decision": dec, "reason": e.get("reason") or e.get("error"),
                    "caller": short(e.get("caller")), "caller_serial": e.get("caller_serial"),
                    "subject_username": e.get("subject_username"), "subject": e.get("subject"),
                    "actor": short(e.get("actor")), "audience": short(e.get("audience")),
                    "requested_scope": e.get("requested_scope") or (e.get("scope") if ev == "token_exchange" else None),
                    "granted_scope": e.get("granted_scope") or j(e.get("scopes")), "tenant": e.get("tenant"),
                    "jti": e.get("jti"), "kid": e.get("kid") or e.get("token_kid"), "key_version": e.get("key_version"),
                    "cnf_x5t": e.get("cnf_x5t"), "presenter_x5t": e.get("presenter_x5t"), "ttl_s": e.get("ttl_s"),
                    "policy_version": e.get("policy_version"), "http_status": e.get("status"),
                    "trace_id": e.get("trace_id")})

# ---------------------------------------------------------------- tóm tắt ca
L = []
L.append(f"{'ID':9} {'AT':6} {'actor':24} {'target':42} {'mong đợi':34} {'thực tế':40} {'policy':7} KQ")
for c in cases:
    exp = f"{c.get('expected_status')} {c.get('expected_reason') or ''}".strip()
    act = f"{c.get('actual_status')} {c.get('actual_reason') or ''}".strip()
    if c["id"] == "AT11-10":
        rep = (c.get("repeats") or [{}])[0]
        rb = rep.get("body") if isinstance(rep.get("body"), dict) else {}
        exp += " → 401 delegation_jti_replay"
        act += f" → {rep.get('status')} {rb.get('reason')}"
    L.append(f"{c['id']:9} {c.get('at') or '':6} {str(c.get('actor'))[:24]:24} {str(c.get('target'))[:42]:42} "
             f"{exp[:34]:34} {act[:40]:40} {str(c.get('policy_version') or ''):7} {'ĐẠT' if c['PASS'] else 'TRƯỢT'}")
n_ok = sum(c["PASS"] for c in cases)
L.append(f"\nTổng: {n_ok}/{len(cases)} ca đạt.")
L.append("\nChi tiết từng ca (mô tả; tóm tắt token — không có chữ ký):")
for c in cases:
    L.append(f"- {c['id']}: {c.get('desc')}")
    extra = {k: c.get(k) for k in ("client_spiffe_id", "client_serial", "client_cert", "server_spiffe_id",
                                   "tls_version", "cipher", "trace_id") if c.get(k)}
    if extra:
        L.append(f"    {json.dumps(extra, ensure_ascii=False)}")
    for k in ("claims", "bearer", "subject", "actor", "issued", "requested"):
        if c.get(k):
            L.append(f"    {k}: {json.dumps(c[k], ensure_ascii=False)}")
    b = c.get("body")
    if isinstance(b, dict):
        b = {k: v for k, v in b.items() if k not in ("keys",)}
        L.append(f"    body: {json.dumps(b, ensure_ascii=False)[:700]}")
    elif b:
        L.append(f"    body: {str(b)[:300]}")
    if c.get("www_authenticate"):
        L.append(f"    WWW-Authenticate: {c['www_authenticate']}")
    for r in c.get("repeats") or []:
        L.append(f"    lặp lại: HTTP {r.get('status')} {json.dumps(r.get('body'), ensure_ascii=False)[:300]}")
open(a.summary, "w", encoding="utf-8").write("\n".join(L) + "\n")

# ---------------------------------------------------------------- tái dựng chuỗi gọi theo trace_id
by_trace = defaultdict(list)
for e in logs:
    if e.get("trace_id"):
        by_trace[e["trace_id"]].append(e)
KEEP = ("edge_request", "authn", "token", "authz", "token_exchange", "delegation", "proxied", "order_created",
        "payment_created", "call_failed")
C = ["Tái dựng chuỗi gọi từ log JSON (D4 = authz, D5 = delegation/token_exchange), sắp theo thời gian, nhóm theo trace_id.",
     "Mỗi dòng: thời điểm | service (pod) | sự kiện | quyết định | lý do | thông tin danh tính/ủy quyền.", ""]
for c in cases:
    tids = [c.get("trace_id")] + [r.get("trace_id") for r in c.get("repeats") or []]
    evs = sorted((e for t in tids if t for e in by_trace.get(t, []) if e.get("event") in KEEP), key=lambda e: e["ts"])
    if not evs:
        continue
    C.append(f"=== {c['id']} {c.get('at') or ''} — {c.get('desc')}  (trace_id {c.get('trace_id')}, kết quả HTTP "
             f"{c.get('actual_status')}, {'ĐẠT' if c['PASS'] else 'TRƯỢT'})")
    for e in evs:
        ev = e["event"]
        info = []
        if ev == "edge_request":
            info.append(f"{e.get('method')} {e.get('path')} → {e.get('upstream') or ''} HTTP {e.get('status')}")
        if ev in ("authn",):
            info.append(f"caller={short(e.get('caller'))} serial={e.get('transport_serial') or e.get('signer_serial')} "
                        f"authn={e.get('authn') or e.get('layer')} listener={e.get('listener')}")
        if ev == "token":
            info.append(f"user={e.get('subject_username')} tenant={e.get('tenant')} scopes={j(e.get('scopes'))}")
        if ev == "authz":
            info.append(f"caller={short(e.get('caller'))} serial={e.get('caller_serial')} {res(e.get('resource'))}:"
                        f"{e.get('action')} subject={e.get('subject_username') or e.get('subject')} "
                        f"actor={short(e.get('actor'))} tenant={e.get('tenant')} token={e.get('token_kind')} "
                        f"policy_version={e.get('policy_version')} rule={e.get('rule')} pdp_ms={e.get('pdp_ms')}")
        if ev == "token_exchange":
            info.append(f"→ sts HTTP {e.get('status')} aud={short(e.get('audience'))} scope={e.get('scope')} "
                        f"granted={e.get('granted_scope')} expires_in={e.get('expires_in')}")
        if ev == "delegation":
            info.append(f"step={e.get('step') or 'exchange'} caller={short(e.get('caller'))} "
                        f"serial={e.get('caller_serial')} sub={e.get('subject_username') or e.get('subject')} "
                        f"act={short(e.get('actor'))} aud={short(e.get('audience'))} "
                        f"scope={e.get('granted_scope') or j(e.get('scopes'))} jti={e.get('jti')} kid={e.get('kid')} "
                        f"key_version={e.get('key_version')} cnf={e.get('cnf_x5t')} ttl={e.get('ttl_s')} "
                        f"policy_version={e.get('policy_version')}")
        if ev in ("order_created", "payment_created"):
            info.append(" ".join(f"{k}={e.get(k)}" for k in ("order_id", "payment_id", "subject_username", "tenant",
                                                             "actor", "route", "payment_status", "policy_version")
                                 if e.get(k) is not None))
        if ev == "proxied":
            info.append(f"route={e.get('route')} caller={short(e.get('caller'))} status={e.get('status')}")
        if e.get("detail") and e.get("decision") == "deny":
            info.append(f"detail={str(e['detail'])[:160]}")
        C.append(f"  {e['ts']} | {e.get('service'):11} ({str(e.get('pod') or '')[-5:]}) | {ev:15} | "
                 f"{e.get('decision') or '':5} | {e.get('reason') or '':28} | {' '.join(info)}")
    C.append("")
open(a.chain, "w", encoding="utf-8").write("\n".join(C) + "\n")
print(f"{n_ok}/{len(cases)} ca đạt; D4 {a.d4}; D5 {a.d5}; tóm tắt {a.summary}; chuỗi {a.chain}")
