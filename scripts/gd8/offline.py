"""GĐ8 — phần demo không cần cụm: tổng kết định lượng (cảnh 11) và phương án dự phòng cho từng cảnh khi lab lỗi.

  python -X utf8 scripts/gd8/offline.py summary        # cảnh 11: D7 (P0 vs mới), ma trận truy vết, D8 p50/p95/p99, cold start, AT-13, D9
  python -X utf8 scripts/gd8/offline.py scene N        # dự phòng cảnh N (1…10): các ca D7 đã ghi + file bằng chứng để mở
  python -X utf8 scripts/gd8/offline.py at13 FILE      # in các dòng JSON của diễn tập AT-13 (scripts/gd6/remote.sh at13)
  python -X utf8 scripts/gd8/offline.py rows FILE      # in các ca (id, HTTP, lý do, mô tả) của một file raw GĐ5 (xoay KEK)

Chỉ đọc evidence/*.csv và docs/GD*/; không ghi gì.
"""
from __future__ import annotations

import csv
import glob
import json
import os
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EV = ROOT / "evidence"
G, R, Y, B, D, X = "\033[32m", "\033[31m", "\033[33m", "\033[1m", "\033[2m", "\033[0m"

# cảnh → (tiêu đề, AT trong D7, file bằng chứng nên mở)
SCENES = {
    1: ("Chuỗi tin cậy Root offline → Vault → SPIRE → SVID", [],
        ["docs/GD2/evidence/identity-verify-*.txt", "docs/GD1/evidence/pki-*.txt"]),
    2: ("Service ≠ Instance ≠ Host; scale; cold start", ["AT-02"],
        ["evidence/D1_service_ontology.csv", "evidence/D2_credential_lifecycle.csv", "docs/GD2/evidence/track-a-*.txt",
         "docs/GD6/evidence/bench-coldstart-*.png"]),
    3: ("AT-01 P0 vs kiến trúc mới", ["AT-01"], ["evidence/D3_authentication.csv"]),
    4: ("Track C: exact SPIFFE ID, CA lạ, trust domain lạ", ["AT-04", "AT-03", "AT-05"], ["evidence/D3_authentication.csv"]),
    5: ("Track D: phát lại / sửa request qua proxy", ["AT-06", "AT-07"], ["evidence/D3_authentication.csv"]),
    6: ("Track E: authenticated-but-unauthorized, fail-closed", ["AT-08", "AT-09"], ["evidence/D4_authz.csv"]),
    7: ("Track F: token exchange, sub/act/aud", ["AT-10", "AT-11"], ["evidence/D5_delegation.csv", "docs/GD4/evidence/chain-*.txt"]),
    8: ("Track G/H: KEK, DB động, secret tĩnh", ["AT-12", "AT-14", "AT-15"],
        ["evidence/D6_key_use.csv", "docs/GD6/evidence/secrets-*.txt"]),
    9: ("Vòng đời: thu hồi AT-13, xoay KEK, SPIRE ngừng", ["AT-13", "SPIRE-down"],
        ["docs/GD6/evidence/at13-timeline-*.png", "docs/GD5/evidence/rotate-*.txt"]),
    10: ("Audit theo danh tính + chuỗi băm", [], ["docs/GD5/evidence/audit-*.txt", "docs/GD4/evidence/chain-*.txt"]),
}


def rows(name: str) -> list[dict]:
    p = EV / name
    return list(csv.DictReader(open(p, encoding="utf-8-sig"))) if p.exists() else []


def latest(pattern: str) -> list[str]:
    fs = sorted(glob.glob(str(ROOT / pattern)), key=os.path.getmtime)
    return [os.path.relpath(f, ROOT).replace("\\", "/") for f in fs[-1:]]


def h(t: str) -> None:
    print(f"\n{B}── {t}{X}")


def d7_table(ats: list[str]) -> None:
    d7 = rows("D7_attacks.csv")
    sel = [r for r in d7 if any(r["at"] == a or r["at"].startswith(a) or (a == "SPIRE-down" and r["suite"] == "gd6-spire-down") for a in ats)]
    if not sel:
        print("   (không có ca D7)")
        return
    for r in sel:
        mark = f"{G}PASS{X}" if r["result"] == "PASS" else f"{R}{r['result']}{X}"
        sysm = f"{Y}P0 {X}" if r["system"] == "P0" else "mới"
        print(f"   {r['case_id']:10} {sysm} {r['kind']:7} {mark}  {r['actual_decision']:5} {r['actual_reason'][:38]:38} "
              f"{D}{r['scenario'][:70]}{X}")
    print(f"   {D}nguồn: evidence/D7_attacks.csv (run_ts {sel[-1]['run_ts']}){X}")


def scene(n: str) -> int:
    k = int(n)
    t, ats, files = SCENES[k]
    print(f"{B}Dự phòng cảnh {k} — {t}{X} (kết quả đã ghi, không cần cụm)")
    if ats:
        d7_table(ats)
    h("bằng chứng nên mở")
    for p in files:
        got = latest(p)
        print(f"   {got[0] if got else p + '  (chưa có)'}")
    return 0


def summary() -> int:
    d7 = rows("D7_attacks.csv")
    print(f"{B}Cảnh 11 — Tổng kết định lượng: P0 so với kiến trúc service identity{X}")
    h("Bộ tấn công AT-01…AT-15 (evidence/D7_attacks.csv)")
    by = defaultdict(lambda: {"p0": 0, "p0_ok": 0, "new": 0, "blocked": 0, "ctrl": 0, "fail": 0})
    for r in d7:
        a = r["at"] if r["at"].startswith("AT-") else ("SPIRE-down" if r["suite"] == "gd6-spire-down" else None)
        if not a:
            continue
        s = by[a]
        if r["result"] != "PASS":
            s["fail"] += 1
        if r["system"] == "P0":
            s["p0"] += 1
            s["p0_ok"] += r["actual_decision"] == "allow"
        elif r["kind"] == "attack":
            s["new"] += 1
            s["blocked"] += r["attack_blocked"].lower() in ("true", "1", "yes")
        else:
            s["ctrl"] += 1
    print(f"   {'AT':10} {'P0: tấn công thành công':24} {'mới: bị chặn':14} {'đối chứng/diễn tập':19} lỗi")
    tot = defaultdict(int)
    for a in sorted(by, key=lambda x: (not x.startswith("AT"), x)):
        s = by[a]
        for k2, v in s.items():
            tot[k2] += v
        p0 = f"{s['p0_ok']}/{s['p0']}" if s["p0"] else "—"
        nb = f"{s['blocked']}/{s['new']}" if s["new"] else "—"
        print(f"   {a:10} {p0:24} {nb:14} {s['ctrl']:<19} {R if s['fail'] else ''}{s['fail']}{X}")
    print(f"   {B}{'tổng':10} {str(tot['p0_ok']) + '/' + str(tot['p0']):24} {str(tot['blocked']) + '/' + str(tot['new']):14} "
          f"{tot['ctrl']:<19} {tot['fail']}{X}")

    tr = list(csv.DictReader(open(ROOT / "docs/GD7/traceability.csv", encoding="utf-8-sig")))
    sr = list(csv.DictReader(open(ROOT / "docs/GD7/sr-status.csv", encoding="utf-8-sig")))
    h("Ma trận truy vết (docs/GD7/traceability.csv, kiểm bằng make gd7-trace)")
    cnt = defaultdict(int)
    for r in tr:
        cnt[r["status"]] += 1
    print("   dòng TR: " + ", ".join(f"{k} {v}" for k, v in sorted(cnt.items())) + f"  (tổng {len(tr)})")
    cnt = defaultdict(int)
    for r in sr:
        cnt[r["status"]] += 1
    print("   yêu cầu SR: " + ", ".join(f"{k} {v}" for k, v in sorted(cnt.items())) + f"  (tổng {len(sr)})")
    for r in tr:
        if r["status"] not in ("verified",):
            print(f"   {Y}{r['row_id']}{X} {r['status']}: {r['threat'][:80]}")

    d8 = rows("D8_perf.csv")
    h("Độ trễ đầu-cuối (k6, 20 req/s × 60 s × 3 lần, trung bình 3 lần — evidence/D8_perf.csv)")
    print(f"   {'cấu hình':34} {'p50':>7} {'p95':>7} {'p99':>7}  Δp50 vs P0")
    for r in d8:
        if r["kind"] == "latency_mean_of_runs":
            print(f"   {r['config_name']:34} {r['p50_ms']:>7} {r['p95_ms']:>7} {r['p99_ms']:>7}  +{r['delta_p50_vs_p0_ms']} ms")
    for r in d8:
        if r["kind"] in ("cold_start_summary", "cold_start_delta"):
            print(f"   {r['config_name']:34} trung vị {float(r['p50_ms']) / 1000:.2f} s")
    for r in d8:
        if r["kind"] == "lifecycle" and r["metric"] in ("revocation_to_deny_s", "restore_to_ok_s", "outage_s"):
            print(f"   {r['config']:8} {r['metric']:22} {r['value']:>6} {r['unit']}  {D}{r['config_name'][:70]}{X}")

    d9 = rows("D9_pqc.csv")
    if d9:
        h("Track J (rút gọn, đo cục bộ trong image service — evidence/D9_pqc.csv)")
        for r in d9:
            print(f"   {r['variant']:18} {r['negotiated_group']:18} tổng {r['total_bytes']:>5} B (Δ {r['delta_bytes_vs_x25519']:>5})  "
                  f"p50 {r['handshake_ms_p50']} ms")
        print(f"   {D}chỉ claim PQ cho trao đổi khóa TLS 1.3; chứng chỉ/chữ ký SVID vẫn ECDSA P-256/P-384{X}")
    return 0


def at13(path: str) -> int:
    for l in open(path, encoding="utf-8"):
        if not l.startswith("{"):
            continue
        r = json.loads(l)
        ok = f"{G}✔{X}" if r.get("pass") else f"{R}✘{X}"
        m = {k: r[k] for k in ("apply_s", "rotation_frac_ttl", "entry_removed_s", "revocation_to_deny_s", "restore_to_ok_s",
                               "ttl_s", "svid_not_after_at_revoke", "last_ok_at") if r.get(k) not in (None, "")}
        print(f"   {ok} {r.get('id'):8} {r.get('actual_decision'):5} {str(r.get('actual_reason'))[:28]:28} "
              f"{Y}{json.dumps(m, ensure_ascii=False)}{X}")
        print(f"      {D}{r.get('desc', '')[:120]}{X}")
    return 0


def rows_(path: str) -> int:
    bad = 0
    for l in open(path, encoding="utf-8"):
        if not l.startswith("{"):
            continue
        r = json.loads(l)
        if str(r.get("id", "")).startswith("G5-T"):   # lấy token người dùng: không phải bước của kịch bản
            continue
        ok = r.get("pass")
        bad += not ok
        st = r.get("actual_status")
        reason = str(r.get("actual_reason") or "")[:44]
        print(f"   {G + '✔' + X if ok else R + '✘' + X} {r.get('id', ''):7} {'' if st in (None, 0) else st!s:4} {Y}{reason:44}{X} {r.get('desc', '')[:110]}")
    return 1 if bad else 0


if __name__ == "__main__":
    c = sys.argv[1] if len(sys.argv) > 1 else ""
    if c == "rows":
        sys.exit(rows_(sys.argv[2]))
    if c == "summary":
        sys.exit(summary())
    if c == "scene":
        sys.exit(scene(sys.argv[2]))
    if c == "at13":
        sys.exit(at13(sys.argv[2]))
    print(__doc__)
    sys.exit(2)
