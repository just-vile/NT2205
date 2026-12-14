"""Gom bằng chứng thô GĐ2 (docs/GD2/evidence/raw/*.jsonl) thành evidence/D2_credential_lifecycle.csv và in tóm tắt.

  python scripts/gd2/lifecycle_csv.py <raw-dir> <out.csv>

Mỗi dòng CSV là một sự kiện vòng đời credential:
  svid_issued   — SVID đầu tiên của một instance (pod_start, knative_cold_start, track_a, deploy)
  svid_rotated  — Agent xoay SVID (serial mới) trong khi instance vẫn chạy (rotation)
  fetch_denied / fetch_ok — pod thử lấy SVID một lần (negative)
Thời gian: *_ms tính bằng mili giây. pod_created của Kubernetes chỉ chính xác tới giây, nên create_to_*_ms có sai số ±1000 ms;
proc_to_svid_ms và svid_fetch_ms đo trong tiến trình (độ phân giải 10 ms / <1 ms).
"""
import csv
import glob
import json
import os
import statistics
import sys
from datetime import datetime

COLS = ["record_id", "scenario", "run", "event", "service", "spiffe_id", "expected_spiffe_id", "id_match",
        "namespace", "service_account", "pod", "node", "pod_ip", "image_id", "svid_serial", "not_before", "not_after",
        "ttl_s", "key_alg", "sig_alg", "chain_len", "pod_created", "container_started", "proc_start", "first_svid_at",
        "pod_ready", "attempts", "import_ms", "svid_fetch_ms", "proc_to_svid_ms", "create_to_svid_ms",
        "create_to_ready_ms", "request_total_ms", "prev_serial", "rotated_at", "rotation_after_nb_s",
        "rotation_before_na_s", "rotation_frac_ttl", "result", "error", "source"]
PRIO = {"pod_start": 0, "knative_cold_start": 0, "track_a": 1, "negative": 0, "rotation": 5}


def t(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp() if s else None


def ms(a, b):
    return round((t(b) - t(a)) * 1000) if a and b else None


def row(r, src):
    ev = r.get("event") or ("fetch_ok" if r.get("result") == "svid" else "fetch_denied")
    sc = r["scenario"]
    if sc == "rotation" and ev == "svid_issued":
        sc = "deploy"
    out = {
        "scenario": sc, "run": r.get("run"), "event": ev,
        "service": r.get("service") or f"(nhãn {r.get('label')})",
        "spiffe_id": r.get("spiffe_id"), "expected_spiffe_id": r.get("expected_spiffe_id"), "id_match": r.get("id_match"),
        "namespace": r.get("namespace"), "service_account": r.get("service_account"), "pod": r.get("pod"),
        "node": r.get("node"), "pod_ip": r.get("pod_ip"), "image_id": r.get("image_id"), "svid_serial": r.get("serial"),
        "not_before": r.get("not_before"), "not_after": r.get("not_after"), "ttl_s": r.get("ttl_s"),
        "key_alg": r.get("key"), "sig_alg": r.get("sig_alg"), "chain_len": r.get("chain_len"),
        "pod_created": r.get("pod_created"), "container_started": r.get("container_started"),
        "proc_start": r.get("proc_start"), "first_svid_at": r.get("first_svid_at"), "pod_ready": r.get("pod_ready"),
        "attempts": r.get("attempts"), "import_ms": r.get("import_ms"), "svid_fetch_ms": r.get("svid_fetch_ms"),
        "proc_to_svid_ms": r.get("proc_to_svid_ms"),
        "create_to_svid_ms": ms(r.get("pod_created"), r.get("first_svid_at")) if ev == "svid_issued" else None,
        "create_to_ready_ms": ms(r.get("pod_created"), r.get("pod_ready")) if ev == "svid_issued" and sc != "deploy" else None,
        "request_total_ms": round(float(r["request_total_s"]) * 1000) if r.get("request_total_s") else None,
        "prev_serial": r.get("prev_serial"), "rotated_at": r.get("rotated_at"),
        "rotation_after_nb_s": r.get("rotation_after_nb_s"), "rotation_before_na_s": r.get("rotation_before_na_s"),
        "rotation_frac_ttl": r.get("rotation_frac_ttl"),
        "result": r.get("result") or ("ok" if r.get("id_match") else "id_mismatch"),
        "error": (r.get("error") or "")[:160], "source": os.path.basename(src),
    }
    return out


def pct(xs, p):
    xs = sorted(xs)
    k = (len(xs) - 1) * p
    lo, hi = int(k), min(int(k) + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (k - lo)


def stats(xs):
    xs = [float(x) for x in xs if x is not None]
    if not xs:
        return "—"
    f = ".3f" if max(xs) < 10 else ".1f"   # tỷ lệ TTL cần 3 chữ số thập phân
    return (f"n={len(xs):2d} min={min(xs):8{f}} p50={pct(xs, .5):8{f}} p95={pct(xs, .95):8{f}} "
            f"max={max(xs):8{f}} mean={statistics.mean(xs):8{f}}")


def main(raw_dir, out_csv):
    recs = {}
    for src in sorted(glob.glob(os.path.join(raw_dir, "*.jsonl"))):
        for line in open(src, encoding="utf8"):
            if not line.startswith("{"):
                continue
            r = json.loads(line)
            rw = row(r, src)
            key = (rw["event"], rw["pod"], rw["svid_serial"] or rw["scenario"] + str(rw["run"]))
            old = recs.get(key)
            if old is None or PRIO.get(r["scenario"], 9) < PRIO.get(old["_prio"], 9) or (
                    PRIO.get(r["scenario"], 9) == PRIO.get(old["_prio"], 9)):
                rw["_prio"] = r["scenario"]
                recs[key] = rw
    rows = sorted(recs.values(), key=lambda x: (x.get("first_svid_at") or x.get("rotated_at") or x.get("pod_created") or ""))
    os.makedirs(os.path.dirname(out_csv), exist_ok=True)
    with open(out_csv, "w", newline="", encoding="utf8") as f:
        w = csv.DictWriter(f, fieldnames=COLS, extrasaction="ignore")
        w.writeheader()
        for i, r in enumerate(rows, 1):
            r["record_id"] = f"D2-{i:04d}"
            w.writerow({k: ("" if v is None else v) for k, v in r.items()})
    print(f"# D2_credential_lifecycle.csv — {len(rows)} dòng → {out_csv}")
    by = {}
    for r in rows:
        by.setdefault((r["scenario"], r["event"]), []).append(r)
    for (sc, ev), rs in sorted(by.items()):
        print(f"\n## {sc} / {ev}: {len(rs)} dòng")
        if ev == "svid_issued":
            for node in sorted({r["node"] for r in rs}):
                sub = [r for r in rs if r["node"] == node]
                svcs = sorted({r["service"] for r in sub})
                print(f"  node {node} ({', '.join(svcs)}):")
                print(f"    svid_fetch_ms      (thư viện sẵn sàng → có SVID)      {stats([r['svid_fetch_ms'] for r in sub])}")
                print(f"    proc_to_svid_ms    (tiến trình bắt đầu → có SVID)     {stats([r['proc_to_svid_ms'] for r in sub])}")
                print(f"    create_to_svid_ms  (pod được tạo → có SVID, ±1 s)     {stats([r['create_to_svid_ms'] for r in sub])}")
                if any(r["request_total_ms"] for r in sub):
                    print(f"    request_total_ms   (request đầu tiên khi scale từ 0)  {stats([r['request_total_ms'] for r in sub])}")
                print(f"    attempts (Workload API trả PermissionDenied trước khi entry tới Agent, mỗi lần cách 200 ms) "
                      f"{stats([r['attempts'] for r in sub])}")
            print(f"  ID khớp registry: {sum(1 for r in rs if str(r['id_match']) == 'True')}/{len(rs)}")
        elif ev == "svid_rotated":
            print(f"  rotation_after_nb_s  {stats([r['rotation_after_nb_s'] for r in rs])}")
            print(f"  rotation_frac_ttl    {stats([r['rotation_frac_ttl'] for r in rs])}")
            print(f"  serial đổi: {sum(1 for r in rs if r['svid_serial'] != r['prev_serial'])}/{len(rs)}; "
                  f"ID khớp: {sum(1 for r in rs if str(r['id_match']) == 'True')}/{len(rs)}")
        else:
            for r in rs:
                print(f"  {r['pod']:17} {r['namespace']:6} sa={r['service_account']:12} → {r['result']} {r['spiffe_id'] or r['error'][:80]}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
