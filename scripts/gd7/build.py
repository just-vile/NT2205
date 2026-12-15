"""GĐ7 — Đánh giá (Pha 10): dựng và kiểm ma trận truy vết có bằng chứng, D1, D9.

    python scripts/gd7/build.py d1      # evidence/D1_service_ontology.csv (suy từ D2: service ≠ instance ≠ host)
    python scripts/gd7/build.py d9      # evidence/D9_pqc.csv + docs/GD7/evidence/pqc-summary.txt từ raw/pqc-*.jsonl
    python scripts/gd7/build.py trace   # kiểm docs/GD7/traceability.csv + sr-status.csv với evidence/,
                                        # điền cột tính toán từ D7, ghi docs/GD7/evidence/trace-check.txt
    python scripts/gd7/build.py all

`trace` thoát mã 1 nếu có vi phạm: dòng `verified` mà D7 có ca FAIL / tấn công lọt / file bằng chứng không tồn
tại; threat, SR, CR, cơ chế hay invariant nào không có dòng; trạng thái SR không khớp các dòng trích nó; có điều
kiện IP trong code/policy (CHK-NOIP).
"""
from __future__ import annotations

import csv
import datetime as dt
import glob
import json
import os
import re
import statistics
import sys
from collections import Counter, defaultdict

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
EV = os.path.join(ROOT, "evidence")
G7 = os.path.join(ROOT, "docs", "GD7")
G7E = os.path.join(G7, "evidence")
TRACE = os.path.join(G7, "traceability.csv")
SRS = os.path.join(G7, "sr-status.csv")
RANK = {"not_verified": 0, "partial": 1, "verified": 2}
COMPUTED = ["d7_attacks_new", "d7_blocked_new", "d7_p0_attacks", "d7_p0_succeeded", "d7_controls", "d7_fail",
            "evidence_check"]


def rd(path: str) -> list[dict]:
    with open(path, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def toks(s: str) -> list[str]:
    return [t.strip() for t in re.split(r"[;,]", s or "") if t.strip()]


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ============================================================== D1 — Service ontology (từ D2)
def build_d1() -> str:
    import yaml  # PyYAML
    reg = yaml.safe_load(open(os.path.join(ROOT, "platform", "identities", "registry.yaml"), encoding="utf-8"))
    td = reg["trust_domain"]
    d2 = rd(os.path.join(EV, "D2_credential_lifecycle.csv"))
    inst: dict[str, dict] = {}
    for r in d2:
        if r["event"] not in ("svid_issued", "svid_rotated") or r["result"] != "ok" or not r["pod"]:
            continue
        svc = r["service"]
        x = inst.setdefault(r["pod"], {
            "service_id": svc, "spiffe_id": r["spiffe_id"], "instance_id": r["pod"], "host_id": r["node"],
            "pod_ip": r["pod_ip"], "namespace": r["namespace"], "service_account": r["service_account"],
            "runtime": (reg["services"].get(svc, {}).get("runtime") or "deployment"),
            "revision": "", "image_id": r["image_id"], "trust_domain": td, "owner": r["namespace"],
            "deployment_time": "", "first_svid_at": "", "expiry": "", "serials": set(), "scenarios": set(),
            "id_match": set(), "source": set()})
        m = re.match(r"^(.*-\d{5})-deployment-", r["pod"])            # revision Knative: <svc>-0000N
        if m:
            x["revision"] = m.group(1)
        elif r["image_id"]:
            x["revision"] = r["image_id"][:19]
        for k, col in (("deployment_time", "pod_created"), ("first_svid_at", "first_svid_at")):
            v = r.get(col) or (r.get("proc_start") if k == "deployment_time" else "")
            if v and (not x[k] or v < x[k]):
                x[k] = v
        if r["not_after"] and r["not_after"] > x["expiry"]:
            x["expiry"] = r["not_after"]
        x["serials"].add(r["svid_serial"])
        x["scenarios"].add(r["scenario"])
        x["id_match"].add(r["id_match"])
        x["source"].add(r["source"])
    cols = ["record_id", "service_id", "spiffe_id", "instance_id", "host_id", "pod_ip", "runtime", "revision",
            "image_id", "trust_domain", "namespace", "service_account", "owner", "deployment_time",
            "first_svid_at", "expiry", "svid_serials_seen", "id_match", "scenarios", "source"]
    out = os.path.join(EV, "D1_service_ontology.csv")
    rows = sorted(inst.values(), key=lambda x: (x["service_id"], x["deployment_time"], x["instance_id"]))
    with open(out, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(cols)
        for i, x in enumerate(rows, 1):
            w.writerow([f"D1-{i:04d}", x["service_id"], x["spiffe_id"], x["instance_id"], x["host_id"], x["pod_ip"],
                        x["runtime"], x["revision"], x["image_id"], x["trust_domain"], x["namespace"],
                        x["service_account"], x["owner"], x["deployment_time"], x["first_svid_at"], x["expiry"],
                        len(x["serials"]), "|".join(sorted(x["id_match"])), "|".join(sorted(x["scenarios"])),
                        "|".join(sorted(x["source"]))])
    per = defaultdict(lambda: {"inst": 0, "hosts": set(), "ips": set(), "ids": set(), "serials": 0})
    for x in rows:
        p = per[x["service_id"]]
        p["inst"] += 1
        p["hosts"].add(x["host_id"])
        p["ips"].add(x["pod_ip"])
        p["ids"].add(x["spiffe_id"])
        p["serials"] += len(x["serials"])
    lines = [f"D1 — {len(rows)} instance từ {len(d2)} dòng D2 ({now()})",
             "service       instance  host  IP  SVID-serial  SPIFFE-ID"]
    for s, p in sorted(per.items()):
        lines.append(f"{s:13} {p['inst']:8} {len(p['hosts']):5} {len(p['ips']):3} {p['serials']:12}  "
                     f"{len(p['ids'])} ({', '.join(sorted(p['ids']))})")
    print("\n".join(lines))
    return "\n".join(lines)


# ============================================================== D9 — PQC (Track J rút gọn)
def build_d9() -> str:
    files = sorted(glob.glob(os.path.join(G7E, "raw", "pqc-*.jsonl")))
    if not files:
        raise SystemExit("chưa có docs/GD7/evidence/raw/pqc-*.jsonl — chạy: bash scripts/gd7.sh pqc")
    src = files[-1]
    rows = [json.loads(l) for l in open(src, encoding="utf-8") if l.strip()]
    base = next(r for r in rows if r["variant"] == "X25519")
    cols = ["variant", "groups_conf", "negotiated_group", "n", "client_hello_bytes", "server_first_flight_bytes",
            "client_to_server_bytes", "server_to_client_bytes", "total_bytes", "delta_bytes_vs_x25519",
            "handshake_ms_p50", "handshake_ms_p95", "handshake_ms_p99", "delta_p50_ms_vs_x25519", "tls_version",
            "openssl", "python", "image", "ts", "source"]
    out = os.path.join(EV, "D9_pqc.csv")
    with open(out, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, cols, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            r = dict(r)
            r["delta_bytes_vs_x25519"] = r["total_bytes"] - base["total_bytes"]
            r["delta_p50_ms_vs_x25519"] = round(r["handshake_ms_p50"] - base["handshake_ms_p50"], 3)
            r["source"] = os.path.relpath(src, ROOT).replace("\\", "/")
            w.writerow(r)
    lines = [f"Track J (rút gọn) — bắt tay TLS 1.3 của trustkit trong image service, nguồn {os.path.relpath(src, ROOT).replace(chr(92), "/")}",
             f"{rows[0]['openssl']}, Python {rows[0]['python']}, image {rows[0]['image']}",
             f"n = {rows[0]['n']} lần bắt tay / biến thể (sau 20 lần khởi động); mTLS hai chiều, chain 3 chứng chỉ P-256 + Root P-384",
             "",
             f"{'biến thể (Groups)':20} {'nhóm thương lượng':18} {'ClientHello':>11} {'c→s':>6} {'s→c':>6} {'tổng':>6} "
             f"{'Δ byte':>7} {'p50 ms':>7} {'p95 ms':>7}"]
    for r in rows:
        lines.append(f"{r['variant']:20} {r['negotiated_group']:18} {r['client_hello_bytes']:11} "
                     f"{r['client_to_server_bytes']:6} {r['server_to_client_bytes']:6} {r['total_bytes']:6} "
                     f"{r['total_bytes'] - base['total_bytes']:+7} {r['handshake_ms_p50']:7.3f} {r['handshake_ms_p95']:7.3f}")
    txt = "\n".join(lines)
    with open(os.path.join(G7E, "pqc-summary.txt"), "w", encoding="utf-8") as f:
        f.write(txt + "\n")
    print(txt)
    return txt


# ============================================================== CHK-NOIP — không quyết định theo IP (SR-01)
NOIP_RE = re.compile(r"client\.host|remote_addr|x-forwarded-for|peername|ip_address|ipaddress|ip_network|"
                     r"10\.42\.|10\.20\.|cidr|source_ip|net\.cidr|input\.(source|ip|client)", re.I)
# Dòng được phép: IP chỉ được ghi vào log, không tham gia quyết định (đã đọc và ghi lý do).
NOIP_ALLOW = {
    ("services/gateway/app.py", "client = request.client.host if request.client else None"):
        "chỉ ghi vào sự kiện edge_request (log), không dùng trong quyết định",
    ("services/trustkit/trustkit/server.py", "Không tin X-Forwarded-For / proxy headers (proxy_headers=False)"):
        "docstring: khẳng định KHÔNG tin header proxy",
}


def chk_noip() -> tuple[list[str], list[str]]:
    hits, bad = [], []
    for base in ("services", "policies"):
        for dp, _, fs in os.walk(os.path.join(ROOT, base)):
            rel_dp = os.path.relpath(dp, ROOT).replace("\\", "/")
            if rel_dp.startswith("services/p0") or "/tests" in rel_dp or "__pycache__" in rel_dp:
                continue
            for fn in fs:
                if not fn.endswith((".py", ".rego", ".yaml", ".yml", ".json")):
                    continue
                rel = f"{rel_dp}/{fn}"
                for i, line in enumerate(open(os.path.join(dp, fn), encoding="utf-8", errors="replace"), 1):
                    if NOIP_RE.search(line):
                        why = next((v for (p, s), v in NOIP_ALLOW.items() if p == rel and s in line), None)
                        (hits if why else bad).append(f"{rel}:{i}: {line.strip()[:110]}" + (f"  → {why}" if why else ""))
    return hits, bad


# ============================================================== trace — ma trận truy vết
def d7_select(d7: list[dict], sel: str) -> list[dict]:
    out = []
    for t in toks(sel):
        m = re.fullmatch(r"AT-(\d{2})", t)
        for r in d7:
            # AT-xx: theo cột `at`; dòng diễn tập/đối chứng có `at` mô tả (không dạng AT-xx) thì theo tiền tố case_id.
            # Không lấy ca có `at` = AT khác (vd. AT08-09 thuộc AT-11) để không đếm trùng.
            at_is_code = re.fullmatch(r"AT-\d{2}", r["at"] or "") is not None
            if (m and (r["at"] == t or (not at_is_code and r["case_id"].startswith(f"AT{m.group(1)}-")))) or \
               (not m and r["case_id"].startswith(t)):
                if r not in out:
                    out.append(r)
    return out


def build_trace() -> int:
    rows = rd(TRACE)
    hand_cols = [c for c in rows[0].keys() if c not in COMPUTED]
    srs = rd(SRS)
    d7 = rd(os.path.join(EV, "D7_attacks.csv"))
    errs: list[str] = []
    out_lines: list[str] = []

    # ---- 1. cột tính toán từ D7 + kiểm file bằng chứng
    for r in rows:
        sel = d7_select(d7, r["d7_cases"])
        new_att = [x for x in sel if x["system"] == "new" and x["kind"] == "attack"]
        p0_att = [x for x in sel if x["system"] == "P0" and x["kind"] == "attack"]
        ctl = [x for x in sel if x["kind"] in ("control", "drill")]
        fail = [x for x in sel if x["result"] != "PASS"]
        r["d7_attacks_new"] = str(len(new_att)) if sel else ""
        r["d7_blocked_new"] = str(sum(x["attack_blocked"] == "yes" for x in new_att)) if sel else ""
        r["d7_p0_attacks"] = str(len(p0_att)) if sel else ""
        r["d7_p0_succeeded"] = str(sum(x["attack_blocked"] == "no" for x in p0_att)) if sel else ""
        r["d7_controls"] = f"{sum(x['result'] == 'PASS' for x in ctl)}/{len(ctl)}" if ctl else ""
        r["d7_fail"] = str(len(fail)) if sel else ""
        missing = [p for p in toks(r["evidence_files"]) if not os.path.exists(os.path.join(ROOT, p.split("#")[0]))]
        r["evidence_check"] = ("missing: " + " ".join(missing)) if missing else ("ok" if r["evidence_files"] else "none")
        if r["status"] not in RANK:
            errs.append(f"{r['row_id']}: status lạ '{r['status']}'")
        if r["d7_cases"] and not sel:
            errs.append(f"{r['row_id']}: d7_cases '{r['d7_cases']}' không khớp dòng D7 nào")
        if r["status"] == "verified":
            if missing:
                errs.append(f"{r['row_id']}: verified nhưng thiếu file bằng chứng {missing}")
            if not r["evidence_files"]:
                errs.append(f"{r['row_id']}: verified nhưng không có file bằng chứng")
            if fail:
                errs.append(f"{r['row_id']}: verified nhưng D7 có {len(fail)} ca FAIL ({[x['case_id'] for x in fail]})")
            if new_att and r["d7_blocked_new"] != r["d7_attacks_new"]:
                errs.append(f"{r['row_id']}: verified nhưng chỉ chặn {r['d7_blocked_new']}/{r['d7_attacks_new']} ca tấn công")
        elif missing:
            errs.append(f"{r['row_id']}: thiếu file bằng chứng {missing}")

    # ---- 2. phủ: threat, SR, CR, cơ chế, invariant
    def cover(prefix: str, n: int, col: str, pat: str) -> list[str]:
        seen = set()
        for r in rows:
            seen |= set(re.findall(pat, r[col]))
        need = [f"{prefix}{i:02d}" if prefix != "M" and prefix != "I" else f"{prefix}{i}" for i in range(1, n + 1)]
        miss = [x for x in need if x not in seen]
        return miss
    for what, n, col, pat in (("T-", 19, "threat_id", r"T-\d{2}"), ("SR-", 17, "sr", r"SR-\d{2}"),
                              ("CR-", 17, "cr", r"CR-\d{2}"), ("M", 17, "mechanism", r"\bM\d{1,2}\b"),
                              ("I", 10, "invariant", r"\bI\d{1,2}\b")):
        miss = cover(what, n, col, pat)
        if miss:
            errs.append(f"không dòng nào phủ {miss}")

    # ---- 3. trạng thái SR = trạng thái thấp nhất của các dòng trích SR đó
    by_sr: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        for s in re.findall(r"SR-\d{2}", r["sr"]):
            by_sr[s].append(r)
    sr_tab = []
    for s in srs:
        cites = by_sr.get(s["sr"], [])
        derived = min((RANK[r["status"]] for r in cites), default=0)
        derived_name = next(k for k, v in RANK.items() if v == derived)
        listed = set(toks(s["rows"]))
        actual = {r["row_id"] for r in cites}
        if listed != actual:
            errs.append(f"{s['sr']}: cột rows {sorted(listed)} ≠ các dòng trích SR {sorted(actual)}")
        if s["status"] != derived_name:
            errs.append(f"{s['sr']}: status '{s['status']}' ≠ suy từ dòng '{derived_name}'")
        if s["status"] != "verified" and not s["gap"]:
            errs.append(f"{s['sr']}: {s['status']} nhưng không ghi khoảng trống (gap)")
        sr_tab.append((s["sr"], s["level"], s["status"], ", ".join(sorted(actual)), s["tests"]))

    # ---- 4. trạng thái CR (suy ra, chỉ báo cáo)
    by_cr: dict[str, list[str]] = defaultdict(list)
    for r in rows:
        for c in re.findall(r"CR-\d{2}", r["cr"]):
            by_cr[c].append(r["status"])
    cr_tab = [(c, next(k for k, v in RANK.items() if v == min(RANK[x] for x in st)), len(st))
              for c, st in sorted(by_cr.items())]

    # ---- 5. CHK-NOIP
    allowed, bad = chk_noip()
    for b in bad:
        errs.append("CHK-NOIP: " + b)

    # ---- ghi lại ma trận (giữ cột tay, cập nhật cột tính toán)
    with open(TRACE, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, hand_cols + COMPUTED)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in hand_cols + COMPUTED})

    # ---- báo cáo
    st = Counter(r["status"] for r in rows)
    sst = Counter((s["level"], s["status"]) for s in srs)
    att = [x for x in d7 if x["kind"] == "attack"]
    new = [x for x in att if x["system"] == "new"]
    p0 = [x for x in att if x["system"] == "P0"]
    out_lines += [
        f"GĐ7 — kiểm ma trận truy vết ({now()})",
        f"Nguồn: docs/GD7/traceability.csv ({len(rows)} dòng), docs/GD7/sr-status.csv ({len(srs)} SR), "
        f"evidence/D7_attacks.csv ({len(d7)} dòng)",
        "",
        "## 1. Dòng ma trận theo trạng thái",
        "  " + ", ".join(f"{k}: {st.get(k, 0)}" for k in ("verified", "partial", "not_verified")),
        "",
        "## 2. D7 tổng hợp",
        f"  Kiến trúc mới: {sum(x['attack_blocked'] == 'yes' for x in new)}/{len(new)} ca tấn công bị chặn; "
        f"P0: {sum(x['attack_blocked'] == 'no' for x in p0)}/{len(p0)} ca tấn công thành công; "
        f"ca khớp mong đợi (PASS): {sum(x['result'] == 'PASS' for x in d7)}/{len(d7)}",
        "",
        "## 3. Từng dòng: D7 (mới chặn/tổng | P0 thành công/tổng | đối chứng+diễn tập) và file bằng chứng",
    ]
    for r in rows:
        d7s = (f"{r['d7_blocked_new']}/{r['d7_attacks_new']} | {r['d7_p0_succeeded']}/{r['d7_p0_attacks']} | "
               f"{r['d7_controls'] or '—'}") if r["d7_cases"] else "(ngoài D7)"
        out_lines.append(f"  {r['row_id']:6} {r['status']:12} {r['test_id'][:22]:22} D7 {d7s:24} evidence {r['evidence_check']}")
    out_lines += ["", "## 4. SR (trạng thái = thấp nhất của các dòng trích SR)",
                  "  " + ", ".join(f"{lv}/{k}: {v}" for (lv, k), v in sorted(sst.items()))]
    out_lines += [f"  {s:6} {lv} {stt:12} {rws:28} {t}" for s, lv, stt, rws, t in sr_tab]
    out_lines += ["", "## 5. CR (suy ra từ dòng ma trận)"]
    out_lines += [f"  {c:6} {s:12} ({n} dòng)" for c, s, n in cr_tab]
    out_lines += ["", "## 6. CHK-NOIP — không quyết định theo IP (services/ trừ P0, policies/)",
                  f"  {len(bad)} dòng vi phạm, {len(allowed)} dòng khớp mẫu nhưng chỉ ghi log / tài liệu:"]
    out_lines += [f"    {a}" for a in allowed]
    out_lines += ["", "## 7. Kết quả", "  ĐẠT — không vi phạm" if not errs else f"  LỖI — {len(errs)} vi phạm:"]
    out_lines += [f"    - {e}" for e in errs]
    txt = "\n".join(out_lines)
    os.makedirs(G7E, exist_ok=True)
    with open(os.path.join(G7E, "trace-check.txt"), "w", encoding="utf-8") as f:
        f.write(txt + "\n")
    print(txt)
    return 1 if errs else 0


def main() -> None:
    cmd = sys.argv[1] if len(sys.argv) > 1 else "all"
    if cmd in ("d1", "all"):
        build_d1()
    if cmd in ("d9", "all"):
        build_d9()
    if cmd in ("trace", "all"):
        sys.exit(build_trace())


if __name__ == "__main__":
    main()
