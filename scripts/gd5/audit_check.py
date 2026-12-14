"""Kiểm chuỗi băm audit (M12) trên log LẤY TỪ LOKI + thử sửa log trên bản sao. Chạy trên laptop.

  python scripts/gd5/audit_check.py --loki RAW.jsonl --vault-loki RAW.jsonl --keys audit-anchor-keys.json \
      --out audit-chain-TS.json --summary audit-TS.txt

Đầu vào --loki: mỗi dòng {"ts", "labels", "line"} (scripts/gd5/loki_dump.py). Dòng log gốc là JSON một dòng của
trustkit.events (boot_id, seq, prev_hash, hash, spiffe_id, svid_serial ...). Kiểm bằng trustkit.audit.verify_chain:
genesis, seq liên tục, prev_hash, hash (SHA-256 trên JCS RFC 8785), điểm neo Ed25519 (khóa công khai Transit).
Đối chiếu số điểm neo với số lần transit/sign/audit-anchor-<svc> trong audit device của Vault (cũng từ Loki):
xóa điểm neo khỏi log ứng dụng vẫn để lại dấu ở Vault.
"""
from __future__ import annotations

import argparse
import copy
import gzip
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "trustkit"))
from trustkit.audit import link, verify_chain  # noqa: E402


def _open(path: str):
    return gzip.open(path, "rt", encoding="utf-8") if path.endswith(".gz") else open(path, encoding="utf-8")


def load_loki(path: str) -> list[dict]:
    out = []
    for raw in _open(path):
        try:
            e = json.loads(raw)
            rec = json.loads(e["line"])
        except (ValueError, KeyError):
            continue
        if isinstance(rec, dict):
            rec["_loki_labels"] = e.get("labels", {})
            out.append(rec)
    return out


def chain_recs(recs: list[dict]) -> list[dict]:
    return [{k: v for k, v in r.items() if not k.startswith("_loki")} for r in recs if "hash" in r and "seq" in r]


def ts(s: str) -> float:
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def vault_anchor_signs(path: str | None) -> list[dict]:
    """Các request transit/sign/audit-anchor-* (response) trong audit device của Vault: khóa, role, thời điểm, lỗi."""
    if not path:
        return []
    out = []
    for raw in _open(path):
        try:
            e = json.loads(json.loads(raw)["line"])
        except (ValueError, KeyError):
            continue
        req = e.get("request") or {}
        if e.get("type") != "response" or not str(req.get("path", "")).startswith("transit/sign/audit-anchor-"):
            continue
        out.append({"key": req["path"].rsplit("/", 1)[-1], "role": ((e.get("auth") or {}).get("metadata") or {}).get("role"),
                    "time": e.get("time"), "ok": not e.get("error"), "error": e.get("error")})
    return out


def match_anchors(signs: list[dict], anchors: list[dict], slack_s: float = 5.0) -> dict:
    """Mỗi lần ký thành công ở Vault phải có một điểm neo cùng khóa trong log ứng dụng (anchor_ts ± slack).
    Lần ký không khớp = điểm neo đã bị xóa/cắt khỏi log (hoặc log cuối của pod chưa kịp gửi về Loki)."""
    pool = defaultdict(list)
    for a in anchors:
        pool[a.get("key_name")].append(ts(a["anchor_ts"]))
    unmatched, matched = [], 0
    for sg in signs:
        if not sg["ok"]:
            continue
        t = ts(sg["time"])
        cand = [x for x in pool[sg["key"]] if abs(x - t) <= slack_s]
        if cand:
            pool[sg["key"]].remove(min(cand, key=lambda x: abs(x - t)))
            matched += 1
        else:
            unmatched.append({"key": sg["key"], "role": sg["role"], "time": sg["time"]})
    return {"vault_signs_ok": sum(sg["ok"] for sg in signs), "vault_signs_denied": [
                {k: sg[k] for k in ("key", "role", "time", "error")} for sg in signs if not sg["ok"]],
            "matched": matched, "vault_sign_without_app_anchor": unmatched,
            "app_anchor_without_vault_sign": {k: len(v) for k, v in pool.items() if v}}


def anchor_latency(recs: list[dict]) -> dict:
    """Độ trễ lớn nhất từ lúc ghi một bản ghi tới khi nó được một điểm neo phủ (giây), theo chuỗi."""
    by = defaultdict(list)
    for r in recs:
        by[(r.get("service"), r["boot_id"])].append(r)
    out = {}
    for (svc, boot), g in by.items():
        g.sort(key=lambda r: r["seq"])
        anchors = [(r["anchor_seq"], ts(r["anchor_ts"])) for r in g if r.get("event") == "audit_anchor" and r.get("anchor_ts")]
        worst = 0.0
        for r in g:
            if r.get("event") == "audit_anchor":   # bản ghi neo không cần được neo lại
                continue
            cover = [t for n, t in anchors if n >= r["seq"]]
            if cover and r.get("ts"):
                worst = max(worst, min(cover) - ts(r["ts"]))
        out[f"{svc}/{boot[:8]}"] = round(worst, 1)
    return out


# ------------------------------------------------------------------ thử sửa log (trên bản sao)
def rehash_from(recs: list[dict], i: int) -> None:
    """Kẻ tấn công tính lại hash từ bản ghi i tới cuối (không có khóa ký điểm neo)."""
    prev = recs[i - 1]["hash"] if i > 0 else recs[i]["prev_hash"]
    for r in recs[i:]:
        r["prev_hash"] = prev
        body = {k: v for k, v in r.items() if k != "hash"}
        r["hash"] = prev = link(prev, body)


def tamper_cases(chain: list[dict], keys: dict) -> list[dict]:
    chain = sorted(chain, key=lambda r: r["seq"])
    anchors = [i for i, r in enumerate(chain) if r.get("event") == "audit_anchor"]
    # bản ghi mục tiêu: quyết định authz/key_use nằm trước điểm neo đầu tiên (đã được neo)
    first_anchor_seq = chain[anchors[0]]["anchor_seq"] if anchors else chain[-1]["seq"]
    cand = [i for i, r in enumerate(chain) if r["seq"] < first_anchor_seq and r.get("event") in
            ("authz", "key_use", "db_credential", "vault_login", "payment_created", "delegation")]
    t = cand[-1] if cand else len(chain) // 2
    target = chain[t]
    cases = []

    def run(name: str, desc: str, mutate) -> None:
        c = copy.deepcopy(chain)
        mutate(c)
        rep = verify_chain(c, keys)[0]
        codes = sorted({e["code"] for e in rep.errors})
        cases.append({"case": name, "desc": desc, "target_seq": target["seq"], "target_event": target.get("event"),
                      "detected": not rep.ok, "error_codes": codes, "first_error": rep.errors[0] if rep.errors else None})

    def flip(c):
        r = c[t]
        if "decision" in r:
            r["decision"] = "allow" if r["decision"] != "allow" else "deny"
        else:
            r["event"] = r["event"] + "_x"
    run("modify", f"Sửa nội dung bản ghi seq {target['seq']} ({target.get('event')}), giữ nguyên hash", flip)
    run("modify+rehash-one", "Sửa và tính lại hash của chính bản ghi đó", lambda c: (flip(c), rehash_from(c[:t + 1], t)))
    run("modify+rehash-tail", "Sửa rồi tính lại toàn bộ chuỗi phía sau (không có khóa Transit để ký lại điểm neo)",
        lambda c: (flip(c), rehash_from(c, t)))

    def forge_anchor(c):
        flip(c); rehash_from(c, t)
        for r in c[t:]:
            if r.get("event") == "audit_anchor":
                r["anchor_hash"] = next(x["hash"] for x in c if x["seq"] == r["anchor_seq"])
        rehash_from(c, t)
    run("modify+rehash+fix-anchor-hash", "Như trên và sửa luôn anchor_hash trong điểm neo (chữ ký Ed25519 không khớp)", forge_anchor)
    run("delete", f"Xóa bản ghi seq {target['seq']}", lambda c: c.pop(t))
    run("delete+rehash-tail", "Xóa rồi đánh lại seq/hash phần sau", lambda c: (c.pop(t), [r.update(seq=r["seq"] - 1) for r in c[t:]],
                                                                               rehash_from(c, t)))
    run("insert", "Chèn một bản ghi giả (seq trùng) ngay sau mục tiêu",
        lambda c: c.insert(t + 1, {**c[t], "event": "authz", "decision": "allow", "reason": "forged"}))
    run("reorder", "Đổi chỗ seq của hai bản ghi liền nhau",
        lambda c: (c[t].update(seq=c[t + 1]["seq"]), c[t + 1].update(seq=c[t]["seq"] - 1)))
    if anchors:
        a = anchors[-1]
        run("truncate-incl-anchor", "Cắt bỏ phần đuôi từ điểm neo cuối (phần còn lại vẫn là chuỗi hợp lệ — phát hiện "
            "bằng đối chiếu lần ký transit/sign ở Vault audit)", lambda c: c.__delitem__(slice(a, None)))
        cases[-1]["cut_seq"] = chain[a]["seq"]
    return cases


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--loki", required=True)
    ap.add_argument("--vault-loki")
    ap.add_argument("--keys", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--summary", required=True)
    a = ap.parse_args()
    keys = json.load(open(a.keys, encoding="utf-8"))
    recs = load_loki(a.loki)
    chain = chain_recs(recs)
    by_group = defaultdict(list)
    for r in chain:
        by_group[(r["spiffe_id"], r["boot_id"])].append(r)
    reports, partial = [], set()
    for g in by_group.values():
        rep = verify_chain(g, keys)[0]
        if rep.first_seq != 1:   # pod khởi động trước cửa sổ Loki: kiểm từ bản ghi đầu tiên có trong cửa sổ
            rep = verify_chain(g, keys, require_genesis=False)[0]
            partial.add(rep.boot_id)
            # điểm neo nằm trong cửa sổ nhưng phủ bản ghi TRƯỚC cửa sổ: không kiểm được, không phải lỗi
            edge = [e for e in rep.errors if e["code"] == "anchor_target_missing" and e["anchor_seq"] < rep.first_seq]
            rep.errors = [e for e in rep.errors if e not in edge]
            rep.anchors -= len(edge)
        reports.append(rep)
    latency = anchor_latency(chain)
    signs = vault_anchor_signs(a.vault_loki)
    app_anchor_recs = [r for r in chain if r.get("event") == "audit_anchor" and r.get("anchor_ts")]
    cross = match_anchors(signs, app_anchor_recs)
    # chuỗi để thử sửa: chuỗi có genesis (seq 1) và nhiều điểm neo nhất
    best = max((g for g in by_group.values() if min(x["seq"] for x in g) == 1),
               key=lambda g: (sum(x.get("event") == "audit_anchor" for x in g), len(g)), default=None)
    tam = tamper_cases(best, keys) if best else []
    for c in tam:   # cắt đuôi: chuỗi còn lại vẫn hợp lệ → phát hiện bằng đối chiếu với lần ký ở Vault
        if c["case"].startswith("truncate"):
            kept = [r for r in app_anchor_recs if not (r["boot_id"] == best[0]["boot_id"] and r["seq"] >= c["cut_seq"])]
            miss = match_anchors(signs, kept)["vault_sign_without_app_anchor"]
            base = {(x["key"], x["time"]) for x in cross["vault_sign_without_app_anchor"]}
            new = [x for x in miss if (x["key"], x["time"]) not in base]
            c["detected_by_vault_audit"] = bool(new)
            c["vault_signs_without_anchor"] = new
            c["detected"] = c["detected"] or bool(new)
            if new:
                c["error_codes"] = c["error_codes"] + ["vault_sign_without_app_anchor"]
    labels = Counter(json.dumps({k: v for k, v in (r.get("_loki_labels") or {}).items() if k in ("namespace", "app", "audit")},
                                sort_keys=True) for r in recs if "hash" in r)
    res = {"loki_lines": len(recs), "chained_records": len(chain), "chains": [dict(r.as_dict(), partial=r.boot_id in partial) for r in reports],
           "chains_ok": sum(r.ok for r in reports), "chains_total": len(reports),
           "anchors_valid": sum(r.anchors_valid for r in reports), "anchors": sum(r.anchors for r in reports),
           "max_anchor_latency_s": latency, "anchor_cross_check": cross,
           "loki_label_sets": dict(labels), "tamper_target": {"service": best[0].get("service"), "boot_id": best[0]["boot_id"],
                                                              "records": len(best)} if best else None,
           "tamper": tam}
    Path(a.out).write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")
    L = [f"# GĐ5 — kiểm chuỗi băm audit trên log lấy từ Loki — {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
         f"dòng Loki: {len(recs)}, bản ghi có chuỗi: {len(chain)}, chuỗi: {len(reports)} "
         f"(hợp lệ {res['chains_ok']}), điểm neo hợp lệ: {res['anchors_valid']}/{res['anchors']}", "",
         f"{'service':12} {'pod':42} {'boot':8} {'seq':>11} {'neo':>7} {'đuôi':>5}  kết quả"]
    for r in sorted(reports, key=lambda r: (r.service or "", r.first_seq or 0)):
        L.append(f"{(r.service or '?'):12} {(r.pod or '?')[:42]:42} {r.boot_id[:8]} {r.first_seq:>5}…{r.last_seq:<5} "
                 f"{r.anchors_valid:>3}/{r.anchors:<3} {r.unanchored_tail:>5}  "
                 + ("OK" if r.ok else "LỖI " + ",".join(sorted({e['code'] for e in r.errors})))
                 + (" (bắt đầu trước cửa sổ, không kiểm genesis)" if r.boot_id in partial else ""))
    L += ["", "## độ trễ lớn nhất từ lúc ghi bản ghi tới khi được neo (s) — neo mỗi 100 bản ghi hoặc 60 s nếu có bản ghi mới",
          json.dumps(latency, ensure_ascii=False),
          "", "## đối chiếu: transit/sign/audit-anchor-* trong Vault audit ↔ điểm neo trong log ứng dụng (cùng cửa sổ Loki)",
          f"lần ký thành công: {cross['vault_signs_ok']}, khớp điểm neo: {cross['matched']}",
          "ký ở Vault nhưng không có điểm neo trong log: " + json.dumps(cross["vault_sign_without_app_anchor"], ensure_ascii=False),
          "điểm neo không có lần ký ở Vault: " + json.dumps(cross["app_anchor_without_vault_sign"], ensure_ascii=False),
          "bị từ chối: " + json.dumps(cross["vault_signs_denied"], ensure_ascii=False),
          "", f"## thử sửa log (bản sao chuỗi {res['tamper_target']})"]
    for c in tam:
        L.append(f"{c['case']:32} {'PHÁT HIỆN' if c['detected'] else 'không phát hiện':16} {','.join(c['error_codes']):40} {c['desc']}")
    Path(a.summary).write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n".join(L))
    # chuỗi gốc phải hợp lệ; mọi ca sửa (trừ cắt đuôi) phải bị phát hiện
    bad = [c for c in tam if not c["detected"] and not c["case"].startswith("truncate")]
    return 0 if res["chains_ok"] == res["chains_total"] and not bad else 1


if __name__ == "__main__":
    sys.exit(main())
