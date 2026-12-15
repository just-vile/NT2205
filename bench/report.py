"""GĐ6 — tổng hợp benchmark k6 → evidence/D8_perf.csv + biểu đồ p50/p95/p99 + cold start + revocation-to-deny.

  python bench/report.py --bench RAW.jsonl --cold COLD.jsonl [--at13-mtls M1.jsonl --at13-wlapi M2.jsonl --d7 D7.csv]
                         --csv evidence/D8_perf.csv --outdir docs/GD6/evidence --tag TS

Mỗi dòng bench = summary k6 của MỘT lần chạy (constant-arrival-rate). Percentile của từng lần chạy do k6 tính trên mọi
mẫu của lần đó; bảng tổng hợp lấy trung bình 3 lần chạy (và min–max giữa các lần làm thanh sai số).
Bảng màu: palette tham chiếu của skill dataviz (slot 1–3, đã kiểm CVD), chữ màu trung tính, lưới mờ.
"""
from __future__ import annotations

import argparse
import csv
import json
import statistics as st
from datetime import datetime
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

S1, S2, S3, S4 = "#257de0", "#f47230", "#00b894", "#ec4647"   # categorical slot 1–3 (+ slot 8 chỉ cho "bị từ chối")
TXT, TXT2, GRID = "#191919", "#666666", "#e6e6e6"
CFG_ORDER = ["p0", "mtls", "mtls_new", "authz", "full"]
CFG_LABEL = {"p0": "P0\nHTTP + IP + API key", "mtls": "mTLS\n(kết nối giữ lại)", "mtls_new": "mTLS\n(bắt tay mỗi request)",
             "authz": "mTLS + JWT\n+ OPA", "full": "Đầy đủ + ủy quyền\n(STS + token + OPA)"}
CFG_NAME = {"p0": "P0", "mtls": "mTLS", "mtls_new": "mTLS (mỗi request một bắt tay)", "authz": "mTLS + JWT + OPA",
            "full": "đầy đủ + ủy quyền"}


def load(p):
    if not p or not Path(p).exists():
        return []
    return [json.loads(l) for l in open(p, encoding="utf-8") if l.startswith("{")]


def style(ax):
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color(TXT2)
    ax.tick_params(colors=TXT2, labelsize=9)
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bench"); ap.add_argument("--cold"); ap.add_argument("--at13-mtls"); ap.add_argument("--at13-wlapi"); ap.add_argument("--at13-rows")
    ap.add_argument("--d7"); ap.add_argument("--csv", required=True); ap.add_argument("--outdir", required=True)
    ap.add_argument("--tag", required=True)
    a = ap.parse_args()
    out = Path(a.outdir); out.mkdir(parents=True, exist_ok=True)
    bench, cold = load(a.bench), load(a.cold)
    rows, summ = [], {}
    for r in bench:
        cfg, m = r["cfg"], r.get("metrics", {})
        for metric in ("e2e_ms", "call_ms", "exchange_ms", "http_req_tls_handshaking"):
            v = m.get(metric)
            if not v or not v.get("count") and metric != "http_req_tls_handshaking":
                continue
            reqs = (m.get("http_reqs") or {}).get("count", 0)
            rows.append({"kind": "latency", "config": cfg, "config_name": CFG_NAME.get(cfg, cfg), "run": r["run"],
                         "metric": metric, "n": v.get("count", ""), "avg_ms": round(v["avg"], 2),
                         "p50_ms": round(v["med"], 2), "p90_ms": round(v["p(90)"], 2), "p95_ms": round(v["p(95)"], 2),
                         "p99_ms": round(v["p(99)"], 2), "max_ms": round(v["max"], 2),
                         "rate_rps": r.get("rate"), "duration": r.get("duration"), "http_reqs": reqs,
                         "op_failed": (m.get("op_failed") or {}).get("count", 0),
                         "dropped_iterations": (m.get("dropped_iterations") or {}).get("count", 0),
                         "http_req_failed_rate": round((m.get("http_req_failed") or {}).get("rate", 0), 4),
                         "started": r.get("started"), "k6": "1.4.2", "client_node": "cp-01 (c7i-flex.large)",
                         "server_node": "wk-01 (m7i-flex.large)"})
            if metric == "e2e_ms":
                summ.setdefault(cfg, []).append(v)
    for c in cold:
        rows.append({"kind": "cold_start", "config": f"cold_{c['variant']}",
                     "config_name": "Knative cold start " + ("có SVID" if c["variant"] == "svid" else "không SVID"),
                     "run": c["run"], "metric": "first_request_ms", "n": 1, "avg_ms": c.get("first_request_ms"),
                     "p50_ms": "", "p90_ms": "", "p95_ms": "", "p99_ms": "", "max_ms": c.get("first_request_ms"),
                     "op_failed": 0 if c.get("ok") else 1, "started": c.get("started"),
                     "svid_ms_in_pod": c.get("svid_ms_in_pod"), "k6": "1.4.2", "client_node": "cp-01 (c7i-flex.large)",
                     "server_node": "wk-01 (m7i-flex.large)"})
    # tổng hợp: trung bình các lần chạy
    agg = []
    for cfg in CFG_ORDER:
        vs = summ.get(cfg)
        if not vs:
            continue
        row = {"kind": "latency_mean_of_runs", "config": cfg, "config_name": CFG_NAME[cfg], "run": f"mean({len(vs)})",
               "metric": "e2e_ms", "n": sum(v["count"] for v in vs)}
        for k, col in (("avg", "avg_ms"), ("med", "p50_ms"), ("p(90)", "p90_ms"), ("p(95)", "p95_ms"),
                       ("p(99)", "p99_ms"), ("max", "max_ms")):
            row[col] = round(st.mean(v[k] for v in vs), 2)
            row[col.replace("_ms", "_min")] = round(min(v[k] for v in vs), 2)
            row[col.replace("_ms", "_maxrun")] = round(max(v[k] for v in vs), 2)
        agg.append(row)
    base = next((r for r in agg if r["config"] == "p0"), None)
    for r in agg:
        if base:
            r["delta_p50_vs_p0_ms"] = round(r["p50_ms"] - base["p50_ms"], 2)
            r["delta_p99_vs_p0_ms"] = round(r["p99_ms"] - base["p99_ms"], 2)
    for v in ("svid", "plain"):
        xs = [c["first_request_ms"] for c in cold if c["variant"] == v and c.get("ok") and c.get("first_request_ms")]
        if xs:
            agg.append({"kind": "cold_start_summary", "config": f"cold_{v}",
                        "config_name": "Knative cold start " + ("có SVID" if v == "svid" else "không SVID"),
                        "run": f"n={len(xs)}", "metric": "first_request_ms", "n": len(xs),
                        "avg_ms": round(st.mean(xs), 1), "p50_ms": round(st.median(xs), 1),
                        "max_ms": round(max(xs), 1), "avg_min": round(min(xs), 1),
                        "svid_ms_in_pod": round(st.median([c["svid_ms_in_pod"] for c in cold if c["variant"] == v
                                                           and c.get("svid_ms_in_pod")] or [0]), 1) if v == "svid" else ""})
    cs = [r for r in agg if r["kind"] == "cold_start_summary"]
    if len(cs) == 2:
        d = {r["config"]: r for r in cs}
        agg.append({"kind": "cold_start_delta", "config": "cold_svid - cold_plain", "config_name": "chênh lệch trung vị",
                    "metric": "first_request_ms", "p50_ms": round(d["cold_svid"]["p50_ms"] - d["cold_plain"]["p50_ms"], 1),
                    "avg_ms": round(d["cold_svid"]["avg_ms"] - d["cold_plain"]["avg_ms"], 1)})
    # AT-13: revocation-to-deny (từ D7)
    if a.d7 and Path(a.d7).exists():
        for r in csv.DictReader(open(a.d7, encoding="utf-8-sig")):
            if r["case_id"] in ("AT13-01", "AT13-02", "AT13-03", "AT13-04", "AT13-05", "AT05-13", "SD-04", "SD-06") and r["metric"]:
                m = json.loads(r["metric"])
                for k, v in m.items():
                    agg.append({"kind": "lifecycle", "config": r["case_id"], "config_name": r["scenario"][:90],
                                "metric": k, "value": v, "unit": "s" if k.endswith("_s") else "",
                                "run": r["run_ts"]})
    fields = ["kind", "config", "config_name", "run", "metric", "value", "unit", "n", "avg_ms", "p50_ms", "p90_ms", "p95_ms", "p99_ms",
              "max_ms", "avg_min", "avg_maxrun", "p50_min", "p50_maxrun", "p95_min", "p95_maxrun", "p99_min",
              "p99_maxrun", "delta_p50_vs_p0_ms", "delta_p99_vs_p0_ms", "rate_rps", "duration", "http_reqs", "op_failed",
              "dropped_iterations", "http_req_failed_rate", "svid_ms_in_pod", "started", "k6", "client_node",
              "server_node"]
    Path(a.csv).parent.mkdir(parents=True, exist_ok=True)
    with open(a.csv, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader(); w.writerows(agg + rows)

    charts = []
    # ---- biểu đồ 1: p50/p95/p99 theo cấu hình (thanh ngang nhóm, sai số = min–max giữa các lần chạy)
    lat = [r for r in agg if r["kind"] == "latency_mean_of_runs"]
    if lat:
        fig, ax = plt.subplots(figsize=(9.5, 0.95 * len(lat) + 1.6), dpi=150)
        h = 0.24
        for i, (key, name, col) in enumerate((("p50", "p50", S1), ("p95", "p95", S2), ("p99", "p99", S3))):
            ys = [j + (i - 1) * (h + 0.03) for j in range(len(lat))]
            vals = [r[f"{key}_ms"] for r in lat]
            lo = [r[f"{key}_ms"] - r[f"{key}_min"] for r in lat]
            hi = [r[f"{key}_maxrun"] - r[f"{key}_ms"] for r in lat]
            ax.barh(ys, vals, height=h, color=col, label=name, edgecolor="white", linewidth=1)
            ax.errorbar(vals, ys, xerr=[lo, hi], fmt="none", ecolor=TXT2, elinewidth=0.8, capsize=2)
            for y, v, e in zip(ys, vals, hi):
                if key in ("p50", "p99"):
                    ax.text(v + e + 0.4, y, f"{v:.1f}", va="center", fontsize=7.5, color=TXT)
        ax.set_yticks(range(len(lat)), [CFG_LABEL[r["config"]] for r in lat], fontsize=8.5, color=TXT)
        ax.invert_yaxis()
        ax.set_xlabel("độ trễ (ms) — một thao tác, đo tại client k6", color=TXT2, fontsize=9)
        style(ax)
        n_runs = len(summ.get("p0", []))
        rate = bench[0].get("rate") if bench else "?"
        ax.set_title(f"Độ trễ theo cấu hình bảo mật — k6 {rate} req/s, {bench[0].get('duration') if bench else ''} × "
                     f"{n_runs} lần chạy", loc="left", fontsize=11, color=TXT)
        ax.legend(loc="upper right", frameon=False, fontsize=8.5, ncols=3)
        fig.text(0.01, 0.01, "Thanh = trung bình các lần chạy; vạch = min–max giữa các lần. "
                 "'Đầy đủ + ủy quyền' gồm đổi token ở sts (Vault Transit ký ES256) + request.", fontsize=7, color=TXT2)
        fig.tight_layout(rect=(0, 0.03, 1, 1))
        p = out / f"bench-latency-{a.tag}.png"; fig.savefig(p); plt.close(fig); charts.append(p)
    # ---- biểu đồ 2: cold start Knative có / không SVID (dot plot từng lần + trung vị)
    if cold:
        fig, ax = plt.subplots(figsize=(8.5, 2.6), dpi=150)
        for i, (v, name, col) in enumerate((("plain", "không SVID", S1), ("svid", "có SVID (chờ Workload API)", S2))):
            xs = [c["first_request_ms"] for c in cold if c["variant"] == v and c.get("first_request_ms")]
            if not xs:
                continue
            md = st.median(xs)
            ax.plot([md, md], [i - 0.3, i + 0.3], color=TXT2, linewidth=1.2, zorder=2)
            ax.scatter(xs, [i] * len(xs), s=48, color=col, edgecolor="white", linewidth=1.5, zorder=3, label=name)
            ax.text(md, i + 0.38, f"trung vị {md:.0f} ms", ha="center", fontsize=8, color=TXT)
        ax.set_yticks([0, 1], ["không SVID", "có SVID"], fontsize=9, color=TXT)
        ax.set_ylim(-0.6, 1.8)
        ax.set_xlim(left=0)
        sv = [c["svid_ms_in_pod"] for c in cold if c["variant"] == "svid" and c.get("svid_ms_in_pod")]
        if sv:
            fig.text(0.01, 0.02, f"n = {sum(c['variant'] == 'svid' for c in cold)} lần mỗi biến thể. Trong pod có SVID, riêng "
                     f"thời gian chờ Workload API cấp SVID: trung vị {st.median(sv):.0f} ms "
                     f"({min(sv):.0f}–{max(sv):.0f}).", fontsize=7, color=TXT2)
        ax.set_xlabel("thời gian request đầu tiên khi Knative ở 0 pod (ms)", color=TXT2, fontsize=9)
        style(ax)
        ax.set_title("Cold start Knative: cùng image, có và không lấy SVID trước khi mở cổng", loc="left", fontsize=11,
                     color=TXT)
        fig.tight_layout(rect=(0, 0.06, 1, 1))
        p = out / f"bench-coldstart-{a.tag}.png"; fig.savefig(p); plt.close(fig); charts.append(p)
    # ---- biểu đồ 3: dòng thời gian AT-13 (mTLS tới payment-svc và Workload API, mỗi giây)
    m1, m2 = load(a.at13_mtls), load(a.at13_wlapi)
    if m1:
        def ep(r):
            return datetime.fromisoformat(r["t"].replace("Z", "+00:00")).timestamp()
        t0 = ep(m1[0])
        fig, ax = plt.subplots(figsize=(10, 2.6), dpi=150)
        for i, (rs, name) in enumerate(((m2, "Workload API (X.509 + JWT-SVID mới)"), (m1, "mTLS order-svc → payment-svc"))):
            ok = [(ep(r) - t0) / 60 for r in rs if r.get("ok")]
            no = [(ep(r) - t0) / 60 for r in rs if not r.get("ok")]
            ax.scatter(ok, [i] * len(ok), marker="|", s=90, color=S3, linewidth=1.2)
            ax.scatter(no, [i] * len(no), marker="|", s=90, color=S4, linewidth=1.2)
        rows13 = {r.get("id"): r for r in load(a.at13_rows)}
        r2d = (rows13.get("AT13-04") or {}).get("revocation_to_deny_s")
        marks = []   # (phút, nhãn)
        prev = None
        names = ["SVID mới (TTL 5 phút)", "xoay vòng ở ~½ TTL"]
        k = 0
        for r in m1:
            sv = r.get("server_serial")
            if sv and prev and sv != prev:
                marks.append(((ep(r) - t0) / 60, names[k] if k < len(names) else "SVID mới (sau cấp lại)"))
                k += 1
            prev = sv or prev
        fd = (rows13.get("AT13-04") or {}).get("first_deny") or {}
        if fd.get("epoch") and r2d:
            marks.append(((fd["epoch"] - float(r2d) - t0) / 60, "thu hồi (xóa entry)"))
        fo = (rows13.get("AT13-05") or {}).get("first_ok") or {}
        rs = (rows13.get("AT13-05") or {}).get("restore_to_ok_s")
        if fo.get("epoch") and rs:
            marks.append(((fo["epoch"] - float(rs) - t0) / 60, "cấp lại entry"))
        marks.sort()
        for j, (x, lab) in enumerate(marks):   # vạch có vạch kế sát (< 0,8 phút): nhãn sang trái, tầng trên
            left = j + 1 < len(marks) and marks[j + 1][0] - x < 0.8
            ax.axvline(x, color=TXT2, linewidth=0.8, linestyle=(0, (3, 3)), zorder=1)
            ax.text(x + (-0.04 if left else 0.04), 1.77 if left else 1.45, lab, ha="right" if left else "left",
                    va="bottom", fontsize=7.5, color=TXT)
        ax.set_yticks([0, 1], ["Workload API\n(X.509 + JWT-SVID mới)", "mTLS order-svc\n→ payment-svc"], fontsize=8.5,
                      color=TXT)
        ax.set_ylim(-0.7, 2.15)
        ax.set_xlabel("phút kể từ khi bắt đầu theo dõi (mỗi vạch = 1 lần thử, 1 lần/giây)", color=TXT2, fontsize=9)
        style(ax)
        h = [plt.Line2D([], [], marker="s", linestyle="", color=S3, markersize=7, label="thành công"),
             plt.Line2D([], [], marker="s", linestyle="", color=S4, markersize=7, label="bị từ chối")]
        fig.legend(handles=h, loc="lower right", frameon=False, fontsize=8, ncols=2, bbox_to_anchor=(0.99, 0.0))
        ax.set_title("AT-13: đổi TTL → xoay vòng → thu hồi → khôi phục (TTL diễn tập 5 phút)"
                     + (f" — revocation-to-deny {r2d} s" if r2d else ""), loc="left", fontsize=11, color=TXT)
        fig.tight_layout(rect=(0, 0.05, 1, 1))
        p = out / f"at13-timeline-{a.tag}.png"; fig.savefig(p); plt.close(fig); charts.append(p)
    # ---- bảng văn bản
    L = [f"# GĐ6 — benchmark k6 + cold start + vòng đời credential — {a.tag}", "",
         f"{'cấu hình':34} {'n':>6} {'p50':>8} {'p90':>8} {'p95':>8} {'p99':>8} {'max':>8} {'Δp50 vs P0':>11}"]
    for r in lat:
        L.append(f"{r['config_name']:34} {r['n']:6} {r['p50_ms']:8.2f} {r['p90_ms']:8.2f} {r['p95_ms']:8.2f} "
                 f"{r['p99_ms']:8.2f} {r['max_ms']:8.2f} {r.get('delta_p50_vs_p0_ms', ''):>11}")
    for r in bench:
        m = r.get("metrics", {})
        if r["cfg"] == "full" and m.get("exchange_ms"):
            L.append(f"  full run {r['run']}: đổi token p50 {m['exchange_ms']['med']:.2f} ms, gọi p50 "
                     f"{m['call_ms']['med']:.2f} ms")
    fails = [(r["cfg"], r["run"], (r.get("metrics", {}).get("op_failed") or {}).get("count", 0),
              (r.get("metrics", {}).get("dropped_iterations") or {}).get("count", 0)) for r in bench]
    L.append("  lỗi / bỏ vòng theo lần chạy: " + ", ".join(f"{c}#{n}={f}/{d}" for c, n, f, d in fails))
    for r in agg:
        if r["kind"].startswith("cold_start"):
            L.append(f"{r['config_name']:34} {r.get('run', '')!s:>6} trung vị {r.get('p50_ms')} ms, TB {r.get('avg_ms')} ms"
                     + (f", SVID trong pod {r.get('svid_ms_in_pod')} ms" if r.get("svid_ms_in_pod") else ""))
        if r["kind"] == "lifecycle":
            L.append(f"{r['config']:8} {r['metric']:24} {r['value']} {r['unit']}")
    L += ["", "Biểu đồ: " + ", ".join(p.name for p in charts)]
    (out / f"bench-{a.tag}.txt").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n".join(L))


if __name__ == "__main__":
    main()
