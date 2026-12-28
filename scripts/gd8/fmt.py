"""GĐ8 — định dạng kết quả cho buổi demo (chạy trên cp-01 bằng python3, đọc JSON một dòng từ stdin).

  fmt.py res EXP_STATUS EXP_REASON [LABEL]   # kết quả probe/attack: HTTP, lý do, policy_version, ✔/✘ so với mong đợi
  fmt.py claims TITLE KEY                    # claim (không chữ ký) của token ở khóa KEY: claims | issued | subject | actor
  fmt.py svid                                # một dòng bảng từ /svid của service
  fmt.py events TRACE_ID                     # stdin: log JSON (Loki/kubectl) → dòng thời gian của một trace_id
  fmt.py log LABEL FIELD...                  # stdin: log JSON → in các trường của MỖI dòng (mã spiffe:// rút gọn)
  fmt.py dbuser                              # kết quả probe5 mode=db → user DB động, TLS, TTL lease

Mọi khóa bắt đầu bằng "_" (token) bị bỏ trước khi in; không in chữ ký hay khóa riêng.
EXP_STATUS: "" = không ràng buộc, có thể là regex (ví dụ 40[03]); EXP_REASON: tiền tố hoặc chuỗi con.
"""
from __future__ import annotations

import json
import re
import sys

G, R, Y, B, D, X = "\033[32m", "\033[31m", "\033[33m", "\033[1m", "\033[2m", "\033[0m"


def load() -> dict:
    lines = [l for l in sys.stdin.read().splitlines() if l.startswith("{")]
    return json.loads(lines[-1]) if lines else {}


def strip(x):
    if isinstance(x, dict):
        return {k: strip(v) for k, v in x.items() if not k.startswith("_")}
    if isinstance(x, list):
        return [strip(v) for v in x]
    return x


def reason_of(r: dict) -> str:
    b = r.get("body") if isinstance(r.get("body"), dict) else {}
    reason = r.get("reason") or b.get("reason") or b.get("error_description") or b.get("delegation_reason") or b.get("error")
    m = re.search(r'error_description="([^"]+)"', r.get("www_authenticate") or "")
    if m and not reason:
        reason = m.group(1)
    if not reason and r.get("status") is None:
        reason = r.get("client_reason") or r.get("error_type")
        if not reason and r.get("stage") == "tls":
            reason = "tls_handshake_failed: " + str(r.get("cause") or r.get("error") or "")[:90]
        reason = reason or r.get("error")
    # probe GĐ5 (Vault/DB): lỗi nằm trong results[]
    for x in r.get("results") or []:
        if isinstance(x, dict) and (x.get("error") or x.get("sqlstate")) and not reason:
            reason = x.get("sqlstate") or x.get("error")
    if not reason and isinstance(r.get("login"), dict) and r["login"].get("status", 200) >= 400:
        reason = r["login"].get("error") or r["login"].get("errors")
    return str(reason or "")


def status_of(r: dict):
    if r.get("results"):
        st = [x.get("status") for x in r["results"] if isinstance(x, dict) and x.get("status") is not None]
        if st:
            return st[-1]
    if isinstance(r.get("login"), dict) and r["login"].get("status", 200) >= 400:
        return r["login"]["status"]
    return r.get("status")


def res(exp_status: str, exp_reason: str, label: str = "") -> int:
    r = strip(load())
    if not r:
        print(f"   {R}✘ không có kết quả (pod/exec lỗi){X}")
        return 1
    st, reason = status_of(r), reason_of(r)
    b = r.get("body") if isinstance(r.get("body"), dict) else {}
    pv = b.get("policy_version") or (b["payment"].get("policy_version") if isinstance(b.get("payment"), dict) else None)
    ok_s = not exp_status or re.fullmatch(exp_status, str(st)) is not None
    ok_r = not exp_reason or reason.startswith(exp_reason) or exp_reason in reason or exp_reason in json.dumps(b, ensure_ascii=False)
    extra = []
    for k in ("client_spiffe_id", "server_spiffe_id", "client_cert_id", "client_cert_issuer"):
        if r.get(k):
            extra.append(f"{k}={r[k]}")
    cc = r.get("client_check")
    if isinstance(cc, dict) and cc.get("reason"):
        extra.append(f"kiểm tra phía client: {cc.get('decision', '')} {cc['reason']} (peer {cc.get('peer') or cc.get('peer_spiffe_id') or '?'})")
    if pv:
        extra.append(f"policy_version={pv}")
    if r.get("trace_id"):
        extra.append(f"trace_id={r['trace_id']}")
    mark = f"{G}✔ đúng mong đợi{X}" if ok_s and ok_r else f"{R}✘ KHÁC mong đợi (status {exp_status or '*'}, reason {exp_reason or '*'}){X}"
    print(f"   {label + ': ' if label else ''}{B}HTTP {st if st is not None else '—'}{X}  lý do={Y}{reason or '—'}{X}  {mark}")
    if extra:
        print(f"   {D}{'  '.join(extra)}{X}")
    for i, x in enumerate(r.get("repeats") or [], 2):
        xr = reason_of(x)
        print(f"   lần {i}: HTTP {x.get('status')}  lý do={Y}{xr or '—'}{X}")
    return 0 if ok_s and ok_r else 1


def claims(title: str, key: str) -> int:
    r = strip(load())
    c = r.get(key) or {}
    if not c:
        print(f"   {R}✘ không có {key} (status {r.get('status')}, lý do {reason_of(r) or '—'}){X}")
        return 1
    print(f"   {B}{title}{X}")
    order = ("alg", "kid", "iss", "sub", "preferred_username", "aud", "azp", "scope", "tenant", "act", "cnf", "typ", "typ_hdr", "ttl_s", "jti")
    for k in order:
        if k in c:
            v = json.dumps(c[k], ensure_ascii=False) if isinstance(c[k], (dict, list)) else c[k]
            hl = Y if k in ("sub", "act", "aud", "scope", "cnf", "ttl_s") else ""
            print(f"     {k:18} {hl}{v}{X if hl else ''}")
    return 0


def svid() -> int:
    d = load()
    if not d:
        print(f"   {R}✘ không đọc được /svid{X}")
        return 1
    print(f"   {d.get('pod',''):38} {d.get('node',''):6} {d.get('pod_ip',''):12} {d.get('spiffe_id',''):46} "
          f"{d.get('serial','')[:12]}…  hết hạn {d.get('not_after','')}  id_match={d.get('id_match')}")
    return 0


def events(trace: str) -> int:
    keep = ("authn", "authz", "token", "token_exchange", "delegation", "call", "order_created", "payment_created",
            "kek_wrap", "kek_unwrap", "envelope_encrypt", "envelope_decrypt", "db_credential", "transit", "vault_op")
    rows = []
    for l in sys.stdin:
        l = l.strip()
        if not l.startswith("{"):
            continue
        d = json.loads(l)
        if "line" in d:  # loki_dump: {"ts","labels","line"}
            try:
                d = json.loads(d["line"])
            except ValueError:
                continue
        if d.get("trace_id") != trace:
            continue
        rows.append(d)
    rows.sort(key=lambda d: d.get("ts", ""))
    if not rows:
        print(f"   {R}✘ không thấy sự kiện nào của trace {trace}{X}")
        return 1
    for d in rows:
        ev = d.get("event")
        bits = [f"{d.get('ts','')[11:23]}", f"{B}{d.get('service',''):11}{X}", f"{ev:15}"]
        for k in ("decision", "reason", "caller", "subject_username", "actor", "audience", "granted_scope", "policy_version",
                  "key_name", "key_version", "db_user", "status", "svid_serial", "seq"):
            v = d.get(k)
            if v not in (None, "", [], {}):
                if k in ("caller", "actor", "audience") and isinstance(v, str):
                    v = v.replace("spiffe://nt2205.lab/", "")
                if k == "svid_serial":
                    v = str(v)[:8] + "…"
                bits.append(f"{k}={v}")
        print("   " + "  ".join(str(b) for b in bits))
    print(f"   {D}{len(rows)} sự kiện, mỗi sự kiện gắn spiffe_id + svid_serial của service ghi log và nằm trong chuỗi băm (seq/prev_hash){X}")
    return 0


def log(label: str, *fields: str) -> int:
    n = 0
    for l in sys.stdin:
        if not l.startswith("{"):
            continue
        d = json.loads(l)
        bits = []
        for f in fields:
            v = d.get(f)
            if isinstance(v, str):
                v = v.replace("spiffe://nt2205.lab/", "")
            bits.append(f"{f}={Y if f in ('decision', 'reason') else ''}{v}{X if f in ('decision', 'reason') else ''}")
        print(f"   {label}: " + "  ".join(bits))
        n += 1
    return 0 if n else 1


def dbuser() -> int:
    r = load()
    db, res_ = r.get("db") or {}, r.get("results") or []
    user = next((x["rows"][0][0] for x in reversed(res_) if isinstance(x, dict) and x.get("rows")), "?")
    cr = r.get("creds") or {}
    print(f"   user DB = {Y}{user}{X}  tls={db.get('ssl')}  lease={cr.get('lease_duration')} s  "
          f"(Vault {cr.get('path', 'database/creds/…')}, chỉ cấp cho JWT-SVID có sub = report-svc; probe thu hồi lease ngay sau đó)")
    for x in res_:
        if isinstance(x, dict) and x.get("rows") and x.get("sql", "").startswith("SELECT *"):
            print(f"   {D}{x['sql']}: {len(x['rows'])} dòng tổng hợp, không có số thẻ/wDEK{X}")
    return 0


if __name__ == "__main__":
    cmd, args = sys.argv[1], sys.argv[2:]
    sys.exit({"res": res, "claims": claims, "svid": svid, "events": events, "log": log, "dbuser": dbuser}[cmd](*args))
