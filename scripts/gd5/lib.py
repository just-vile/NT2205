"""Tiện ích dòng lệnh cho scripts/gd5/remote.sh (chạy trên cp-01, python3 chuẩn, không phụ thuộc ngoài).

  lib.py cfg k=v k:=<json> k=env:VAR ...     → JSON một dòng (giá trị bí mật lấy từ biến môi trường, không qua argv)
  lib.py meta ID AT TRACK LAYER ACTOR TARGET EXP_STATUS EXP_REASON DESC
  lib.py emit META [CHECK] < kết quả           → dòng bằng chứng: bỏ khóa "_*", actual_status/reason, pass
         EXP_STATUS, EXP_REASON là regex (fullmatch / search). CHECK: biểu thức Python trên r (kết quả),
         b (body), res (r["result"]), R (r["results"]) — vd. b["payment"]["storage"]["kek_version"] == 2
  lib.py field a.b.c < JSON  |  lib.py tok < JSON (khóa _token)  |  lib.py wrap < psql -At (JSON dòng cuối)
  lib.py ctdiff PRE POST                     → so sánh trạng thái shop.payments trước/sau rewrap (TSV)
"""
import json
import os
import re
import sys
from datetime import datetime, timezone


def _strip(x):
    if isinstance(x, dict):
        return {k: _strip(v) for k, v in x.items() if not k.startswith("_")}
    if isinstance(x, list):
        return [_strip(v) for v in x]
    return x


def cfg(args):
    o = {}
    for a in args:
        k, v = a.split("=", 1)
        if k.endswith(":"):
            o[k[:-1]] = json.loads(v)
        else:
            o[k] = os.environ.get(v[4:], "") if v.startswith("env:") else v
    print(json.dumps(o))


def meta(args):
    keys = ["id", "at", "track", "layer", "actor", "target", "expected_status", "expected_reason", "desc"]
    print(json.dumps(dict(zip(keys, args)), ensure_ascii=False))


def _last_json(s):
    lines = [x for x in s.splitlines() if x.startswith("{")]
    return json.loads(lines[-1]) if lines else None


def emit(args):
    m = json.loads(args[0])
    check = args[1] if len(args) > 1 and args[1] else None
    s = sys.stdin.read().strip()
    r = _last_json(s) or {"status": None, "error": "no output" + (f": {s[-200:]}" if s else "")}
    r = _strip(r)
    b = r.get("body") if isinstance(r.get("body"), dict) else {}
    reason = (b.get("reason") or b.get("error_description") or b.get("delegation_reason") or b.get("error")
              or r.get("reason") or r.get("error"))
    mm = re.search(r'error_description="([^"]+)"', r.get("www_authenticate") or "")
    if mm and not reason:
        reason = mm.group(1)
    if r.get("status") is None and not reason:
        reason = r.get("error_type")
    pay = b.get("payment") if isinstance(b.get("payment"), dict) else {}
    out = {**m, **{k: v for k, v in r.items() if k not in m}, "actual_status": r.get("status"),
           "actual_reason": reason, "policy_version": b.get("policy_version") or pay.get("policy_version")}
    es, er = m.get("expected_status") or "", m.get("expected_reason") or ""
    ok = (not es or re.fullmatch(es, str(r.get("status"))) is not None) and \
         (not er or re.search(er, str(reason or "")) is not None or re.search(er, json.dumps(b, ensure_ascii=False)) is not None)
    if check:
        try:
            c = bool(eval(check, {"__builtins__": {"all": all, "any": any, "len": len, "int": int, "str": str,
                                                      "set": set, "sorted": sorted, "isinstance": isinstance,
                                                      "dict": dict, "list": list, "sum": sum}},
                          {"r": r, "b": b, "res": r.get("result"), "R": r.get("results") or []}))
        except Exception as e:  # noqa: BLE001
            c = False
            out["check_error"] = repr(e)[:200]
        out["check"], out["check_ok"] = check, c
        ok = ok and c
    out["pass"] = bool(ok)
    out["ts_end"] = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    print(json.dumps(out, ensure_ascii=False, default=str))


def field(args):
    s = sys.stdin.read().strip()
    r = _last_json(s) or {}
    for k in args[0].split("."):
        r = r.get(k) if isinstance(r, dict) else (r[int(k)] if isinstance(r, list) and k.isdigit() and int(k) < len(r) else None)
    print("" if r is None else (json.dumps(r) if isinstance(r, (dict, list)) else r))


def tok(_):
    r = _last_json(sys.stdin.read()) or {}
    print(r.get("_token", ""))


def wrap(_):
    s = sys.stdin.read().strip()
    lines = [x for x in s.splitlines() if x.strip()]
    # json_agg của psql có thể xuống dòng: thử từ dòng cuối lùi dần tới khi phần còn lại là một JSON hợp lệ
    for i in range(len(lines) - 1, -1, -1):
        try:
            print(json.dumps({"status": 200, "result": json.loads("\n".join(lines[i:]))}, ensure_ascii=False))
            return
        except ValueError:
            continue
    print(json.dumps({"status": 500, "error": (s or "no output")[-300:]}, ensure_ascii=False))


def ctdiff(args):
    def load(p):
        d = {}
        for line in open(p, encoding="utf-8"):
            f = line.rstrip("\n").split("|")
            if len(f) == 4:
                d[f[0]] = {"kek_version": int(f[1]), "ct_sha256": f[2], "wdek_md5": f[3]}
        return d
    pre, post = load(args[0]), load(args[1])
    common = sorted(set(pre) & set(post))
    moved = [p for p in common if pre[p]["kek_version"] < post[p]["kek_version"]]
    res = {
        "rows_pre": len(pre), "rows_post": len(post), "rows_common": len(common),
        "versions_pre": _count(pre), "versions_post": _count(post),
        "ct_unchanged": sum(pre[p]["ct_sha256"] == post[p]["ct_sha256"] for p in common),
        "ct_changed": [p for p in common if pre[p]["ct_sha256"] != post[p]["ct_sha256"]],
        "rewrapped": len(moved),
        "rewrapped_wdek_changed": sum(pre[p]["wdek_md5"] != post[p]["wdek_md5"] for p in moved),
        "sample": [{"payment_id": p, "kek_version": f'{pre[p]["kek_version"]}→{post[p]["kek_version"]}',
                    "ct_sha256": pre[p]["ct_sha256"][:16] + "… (=)" if pre[p]["ct_sha256"] == post[p]["ct_sha256"]
                    else "changed"} for p in moved[:5]],
    }
    print(json.dumps({"status": 200, "result": res}, ensure_ascii=False))


def _count(d):
    c = {}
    for v in d.values():
        c[str(v["kek_version"])] = c.get(str(v["kek_version"]), 0) + 1
    return c


if __name__ == "__main__":
    {"cfg": cfg, "meta": meta, "emit": emit, "field": field, "tok": tok, "wrap": wrap,
     "ctdiff": ctdiff}[sys.argv[1]](sys.argv[2:])
