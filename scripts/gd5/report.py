"""GĐ5 — gộp bằng chứng: evidence/D6_key_use.csv + docs/GD5/evidence/summary-TS.txt.

  python scripts/gd5/report.py --cases C1.jsonl ... --logs L1.jsonl ... --vault V1.jsonl ... --d6 D6.csv --summary S.txt

D6 = mỗi lần dùng khóa / credential, từ HAI phía:
  source=app    sự kiện trustkit (key_use wrap/unwrap/rewrap, db_credential, db_error, vault_login, vault_token_revoked,
                audit_anchor, kek_rewrap_*), kèm spiffe_id, svid_serial, policy_version, key_version, trace_id,
                vị trí trong chuỗi băm audit (boot_id, seq, hash)
  source=vault  audit device của Vault (response): transit/*, database/creds/*, auth/jwt/login, auth/token/revoke-self —
                role đăng nhập (= service), đường dẫn, kết quả/403. Giá trị nhạy cảm Vault đã HMAC; ở đây chỉ giữ metadata.
case_id: theo trace_id (sự kiện có trace), còn lại theo cửa sổ thời gian của ca (ts_end ca trước, ts_end ca này].
"""
from __future__ import annotations

import argparse
import csv
import json
from bisect import bisect_left
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

APP_EVENTS = {"key_use", "db_credential", "db_error", "vault_login", "vault_token_revoked", "audit_anchor",
              "audit_anchor_error", "kek_rewrap_start", "kek_rewrap_done"}
VAULT_PREFIX = ("transit/", "database/creds/", "auth/jwt/login", "auth/token/revoke-self", "sys/leases")
COLS = ["ts", "case_id", "source", "service", "pod", "spiffe_id", "svid_serial", "vault_role", "event", "key_name", "op",
        "key_version", "from_version", "payment_id", "tenant", "decision", "reason", "db_user", "lease_ttl_s",
        "effective_ttl_s", "policy_version", "trace_id", "vault_path", "vault_operation", "vault_error", "audit_boot_id",
        "audit_seq", "audit_hash"]


def t(s: str) -> float:
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def jl(paths):
    for p in paths:
        for line in open(p, encoding="utf-8"):
            if line.startswith("{"):
                try:
                    yield p, json.loads(line)
                except ValueError:
                    pass


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", nargs="+", required=True)
    ap.add_argument("--logs", nargs="*", default=[])
    ap.add_argument("--vault", nargs="*", default=[])
    ap.add_argument("--d6", required=True)
    ap.add_argument("--summary", required=True)
    a = ap.parse_args()

    cases = [(p, c) for p, c in jl(a.cases) if c.get("id")]
    by_trace, windows = {}, []
    for p, c in cases:
        for k in ("trace_id",):
            if c.get(k):
                by_trace[c[k]] = c["id"]
        if c.get("ts_end"):
            windows.append((t(c["ts_end"]), c["id"]))
    windows.sort()
    ends = [w[0] for w in windows]

    def case_of(ts: str | None, trace: str | None) -> str:
        if trace and trace in by_trace:
            return by_trace[trace]
        if not ts or not windows:
            return ""
        i = bisect_left(ends, t(ts))
        return windows[i][1] if i < len(windows) and windows[i][0] - t(ts) < 120 else ""

    pv_by_trace = {}
    seen, rows = set(), []
    app = [e for _, e in jl(a.logs)]
    for e in app:
        if e.get("event") == "payment_created" and e.get("trace_id"):
            pv_by_trace[e["trace_id"]] = e.get("policy_version")
    for e in app:
        ev = e.get("event")
        if ev not in APP_EVENTS:
            continue
        k = (e.get("boot_id"), e.get("seq"), e.get("hash"), ev, e.get("ts"))
        if k in seen:
            continue
        seen.add(k)
        rows.append({
            "ts": e.get("ts"), "case_id": case_of(e.get("ts"), e.get("trace_id")), "source": "app",
            "service": e.get("service"), "pod": e.get("pod"), "spiffe_id": e.get("spiffe_id"),
            "svid_serial": e.get("svid_serial"), "vault_role": e.get("role"), "event": ev,
            "key_name": e.get("key_name") or ("payments-kek" if ev.startswith("kek_") else ""),
            "op": e.get("op") or e.get("trigger") or "", "key_version": e.get("key_version") or e.get("latest_version"),
            "from_version": e.get("from_version"), "payment_id": e.get("payment_id"), "tenant": e.get("tenant"),
            "decision": e.get("decision") or ("allow" if ev in ("audit_anchor", "db_credential", "kek_rewrap_done") else
                                              "deny" if ev in ("db_error", "audit_anchor_error") else ""),
            "reason": e.get("reason") or e.get("error") or "", "db_user": e.get("username") or e.get("db_user"),
            "lease_ttl_s": e.get("lease_ttl_s"), "effective_ttl_s": e.get("effective_ttl_s"),
            "policy_version": e.get("policy_version") or pv_by_trace.get(e.get("trace_id"), ""),
            "trace_id": e.get("trace_id"), "audit_boot_id": (e.get("boot_id") or "")[:12], "audit_seq": e.get("seq"),
            "audit_hash": (e.get("hash") or "")[:16]})
    vseen = set()
    for _, v in jl(a.vault):
        if v.get("type") != "response":
            continue
        req = v.get("request") or {}
        path = req.get("path", "")
        if not path.startswith(VAULT_PREFIX) or req.get("id") in vseen:
            continue
        vseen.add(req.get("id"))
        auth = v.get("auth") or {}
        role = (auth.get("metadata") or {}).get("role") or (req.get("data") or {}).get("role")
        disp = auth.get("display_name") or ""
        data = (v.get("response") or {}).get("data") or {}
        # đăng nhập thất bại: Vault trả lỗi trong response.data.error (không HMAC nhờ audit_non_hmac_response_keys)
        err = (v.get("error") or (data.get("error") if path.startswith("auth/") else "") or "")
        err = err.replace("1 error occurred:\n\t* ", "").strip()
        if err.startswith("hmac-sha256:"):
            err = "login_rejected (thông báo bị HMAC)"
        kv = data.get("key_version") if isinstance(data.get("key_version"), int) else None
        kind = path.split("/")[1] if path.startswith("transit/") else path.split("/")[0]
        rows.append({
            "ts": v.get("time"), "case_id": case_of(v.get("time"), None), "source": "vault",
            "service": role or "", "spiffe_id": disp[4:] if disp.startswith("jwt-") else disp, "vault_role": role,
            "event": "vault_" + kind, "key_name": path.split("/")[2] if path.startswith("transit/") and path.count("/") >= 2 else "",
            "op": req.get("operation"), "key_version": kv, "decision": "deny" if err else "allow", "reason": err[:120],
            "vault_path": path, "vault_operation": req.get("operation"), "vault_error": err[:120]})
    rows.sort(key=lambda r: (r["ts"] or ""))
    Path(a.d6).parent.mkdir(parents=True, exist_ok=True)
    with open(a.d6, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=COLS, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({k: ("" if r.get(k) is None else r.get(k)) for k in COLS})

    # ---------------- tóm tắt
    L = [f"# GĐ5 — tổng hợp kiểm thử (Track H) — {datetime.now(timezone.utc).isoformat(timespec='seconds')}", ""]
    per_file = defaultdict(list)
    for p, c in cases:
        per_file[Path(p).name].append(c)
    tot = Counter()
    for name, cs in per_file.items():
        ok = sum(bool(c.get("pass")) for c in cs)
        tot["cases"] += len(cs)
        tot["pass"] += ok
        L.append(f"## {name}: {ok}/{len(cs)} ĐẠT")
        for c in cs:
            L.append(f"  {c['id']:10} {str(c.get('at') or ''):6} {str(c.get('actual_status')):5} "
                     f"{str(c.get('actual_reason') or '')[:46]:46} {'ĐẠT ' if c.get('pass') else 'TRƯỢT'}  {c.get('desc', '')[:110]}")
        L.append("")
    L.insert(1, f"tổng: {tot['pass']}/{tot['cases']} ca ĐẠT")
    c = Counter((r["source"], r["event"], r["decision"]) for r in rows)
    L.append("## D6 — số dòng theo nguồn / sự kiện / quyết định")
    for (s, e, d), n in sorted(c.items()):
        L.append(f"  {s:6} {e:22} {d or '-':6} {n}")
    deny_vault = Counter((r["vault_role"], r["vault_path"]) for r in rows if r["source"] == "vault" and r["decision"] == "deny")
    L += ["", "## Vault từ chối (403/400) theo role → đường dẫn"]
    L += [f"  {k[0] or '(chưa đăng nhập)':12} {k[1]:48} {n}" for k, n in sorted(deny_vault.items(), key=lambda x: str(x))]
    kv = Counter((r["op"], r["key_version"], r["decision"]) for r in rows if r["source"] == "app" and r["event"] == "key_use")
    L += ["", "## key_use (app) theo thao tác / phiên bản KEK / quyết định"]
    L += [f"  {k[0]:7} v{k[1]} {k[2]:6} {n}" for k, n in sorted(kv.items(), key=lambda x: str(x))]
    users = sorted({(r["service"], r["db_user"]) for r in rows if r["event"] == "db_credential" and r["db_user"]})
    L += ["", f"## user PostgreSQL động đã cấp: {len(users)}"] + [f"  {s:12} {u}" for s, u in users]
    L += ["", f"D6: {a.d6} ({len(rows)} dòng)"]
    Path(a.summary).write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n".join(L))
    return 0 if tot["pass"] == tot["cases"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
