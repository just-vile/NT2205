"""AT-14 — tổng hợp quét secret tĩnh (gitleaks, đã --redact) + kiểm kê Secret trong cluster → văn bản bằng chứng.

  python secrets_report.py --repo R.json --history H.json --images I.json --image-env E.json --cluster C.jsonl --out OUT.txt

Không in giá trị secret: gitleaks chạy --redact (Secret/Match = "REDACTED"), file này chỉ dùng RuleID/File/StartLine;
kiểm kê cluster chỉ có tên biến/tên Secret/tên khóa.
"""
import argparse
import json
from collections import Counter
from pathlib import Path


def load(p):
    try:
        return json.loads(Path(p).read_text(encoding="utf-8") or "[]")
    except (OSError, ValueError):
        return None


def findings(title, rep, L):
    if rep is None:
        L.append(f"## {title}: KHÔNG CÓ BÁO CÁO (gitleaks lỗi)")
        return -1
    L.append(f"## {title}: {len(rep)} phát hiện")
    for f in rep[:40]:
        L.append(f"  {f.get('RuleID')}: {f.get('File')}:{f.get('StartLine')}"
                 + (f" (commit {f.get('Commit', '')[:8]})" if f.get("Commit") else ""))
    by = Counter(f.get("RuleID") for f in rep)
    if by:
        L.append("  theo luật: " + json.dumps(dict(by), ensure_ascii=False))
    return len(rep)


def main():
    ap = argparse.ArgumentParser()
    for k in ("repo", "history", "images", "image-env", "canary", "cluster", "out"):
        ap.add_argument(f"--{k}", required=True)
    a = ap.parse_args()
    L = ["# GĐ5 — AT-14: secret tĩnh trong repo, image và cấu hình pod (so với baseline P0)", ""]
    n_repo = findings("gitleaks — cây làm việc (file theo dõi + chưa ignore)", load(a.repo), L)
    L.append("")
    n_hist = findings("gitleaks — lịch sử git (mọi commit)", load(a.history), L)
    L.append("")
    n_img = findings("gitleaks — /app của image service (docker export)", load(a.images), L)
    L.append("")
    n_can = findings("đối chứng dương — file kiểu P0 (API_KEY + DATABASE_URL ngẫu nhiên) với cùng cấu hình", load(a.canary), L)
    L.append("")
    L.append("## biến môi trường khai báo trong image (Config.Env) — tên có dạng secret")
    env = load(a.image_env) or {}
    for img, names in env.items():
        sus = [n for n in names if any(x in n.upper() for x in ("KEY", "PASS", "SECRET", "TOKEN", "DATABASE_URL", "DSN"))]
        note = {"GPG_KEY": "GPG_KEY (fingerprint khóa công khai ký bản phát hành CPython của image gốc python — không bí mật)"}
        L.append(f"  {img:44} {', '.join(note.get(n, n) for n in sus) if sus else '(không có)'}")
    L += ["", "## kiểm kê Secret Kubernetes mà pod dùng (env secretKeyRef/envFrom, volume secret) — chỉ tên"]
    rows = {}
    for line in open(a.cluster, encoding="utf-8"):
        if not line.startswith("{"):
            continue
        ns = json.loads(line)
        L.append(f"### namespace {ns['namespace']} — Secret: "
                 + ", ".join(f"{s['name']}[{','.join(s['keys'])}]" for s in ns["secrets"]))
        seen = set()
        for p in ns["pods"]:
            key = (p["app"], p["container"])
            if key in seen:
                continue
            seen.add(key)
            envs = [f"{e['name']}←{e['secret'] or e['from']}" for e in p["secret_env"]]
            envs += [f"envFrom←{x}" for x in p["secret_envFrom"]]
            mounts = [f"{m.get('secret') or 'projected'}@{m['mount']}" for m in p["secret_mounts"]]
            L.append(f"  {p['app'][:28]:28} {p['container'][:14]:14} env: {', '.join(envs) or '-':48} mount: {', '.join(mounts) or '-'}")
            rows[(ns["namespace"], p["app"])] = (envs, mounts)
    app5 = [("shop", "order-svc"), ("shop", "payment-svc"), ("shop", "report-svc"), ("edge", "gateway"), ("security", "sts")]
    static5 = {k: rows.get(k) for k in app5}
    p0 = {k: v for k, v in rows.items() if k[0] == "p0"}
    L += ["", "## kết luận",
          f"  repo (cây làm việc): {n_repo} phát hiện; lịch sử git: {n_hist}; /app trong image: {n_img}",
          "  5 service GĐ5: " + "; ".join(f"{k[1]}: env secret={len(v[0]) if v else '?'}, mount secret={len(v[1]) if v else '?'}"
                                         for k, v in static5.items()),
          "  P0 (baseline): " + "; ".join(f"{k[1]}: {', '.join(v[0])}" for k, v in p0.items())]
    L.append(f"  đối chứng dương: {n_can} phát hiện (cấu hình/allowlist không che secret thật)")
    # Ngoại lệ đã ghi nhận: chứng chỉ TLS biên của gateway (pki_int, 90 ngày) cho client ngoài mesh — không phải
    # credential ứng dụng (API key/mật khẩu/connection string); rủi ro còn lại ghi ở docs/GD5/README.md.
    TLS_OK = {"gateway-edge-tls"}
    app_mounts = {k: [m for m in v[1] if m.split("@")[0] not in TLS_OK] for k, v in static5.items() if v}
    L.append("  ngoại lệ: gateway-edge-tls (chứng chỉ TLS biên do pki_int cấp, 90 ngày) — không phải secret ứng dụng")
    ok = n_can > 0 and n_repo == 0 and n_img == 0 and all(v is not None and not v[0] for v in static5.values()) \
        and not any(app_mounts.values())
    L.append(f"  KẾT QUẢ AT-14: {'ĐẠT' if ok else 'TRƯỢT'} — không còn secret tĩnh trong repo/image/cấu hình pod của 5 service")
    Path(a.out).write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n".join(L))

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
