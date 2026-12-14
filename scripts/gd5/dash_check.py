"""Kiểm dashboard Grafana GĐ5 (chạy trên cp-01): Grafana đã nạp dashboard (provisioning từ ConfigMap) và MỖI truy vấn
của panel trả dữ liệu khi chạy qua chính Grafana (/api/ds/query, datasource Loki) trong cửa sổ RANGE (mặc định 3h).

  python3 dash_check.py [UID] [RANGE]   → mỗi panel một dòng JSON; dòng cuối: tổng kết

Mật khẩu admin Grafana đọc từ Secret observability/grafana-admin trong tiến trình này, không in, không qua argv.
"""
import base64
import json
import subprocess
import sys
import urllib.request

UID = sys.argv[1] if len(sys.argv) > 1 else "nt2205-gd5"
RANGE = sys.argv[2] if len(sys.argv) > 2 else "3h"


def kc(*a):
    return subprocess.run(["kubectl", *a], check=True, capture_output=True, text=True).stdout


sec = json.loads(kc("-n", "observability", "get", "secret", "grafana-admin", "-o", "json"))["data"]
auth = "Basic " + base64.b64encode(base64.b64decode(sec["admin-user"]) + b":" + base64.b64decode(sec["admin-password"])).decode()
del sec
ip = kc("-n", "observability", "get", "svc", "grafana", "-o", "jsonpath={.spec.clusterIP}").strip()
BASE = f"http://{ip}"


def api(path, body=None):
    req = urllib.request.Request(BASE + path, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": auth, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


d = api(f"/api/dashboards/uid/{UID}")
dash, meta = d["dashboard"], d["meta"]
print(json.dumps({"dashboard": dash["title"], "uid": UID, "folder": meta.get("folderTitle"), "provisioned": meta.get("provisioned"),
                  "panels": len([p for p in dash["panels"] if p.get("type") != "row"]), "version": dash.get("version")},
                 ensure_ascii=False))
ok = 0
total = 0
for p in dash["panels"]:
    for t in p.get("targets", []):
        expr = t["expr"].replace("$service", ".*")
        total += 1
        q = {"refId": "A", "datasource": {"type": "loki", "uid": t.get("datasource", {}).get("uid", "loki")}, "expr": expr,
             "queryType": "range", "maxLines": 50, "intervalMs": 60000, "maxDataPoints": 200}
        try:
            r = api("/api/ds/query", {"queries": [q], "from": f"now-{RANGE}", "to": "now"})
            res = r["results"]["A"]
            frames = res.get("frames", [])
            rows = sum(len((f.get("data") or {}).get("values", [[]])[0] or []) for f in frames)
            # tổng giá trị (panel số liệu) — cột số cuối cùng của mỗi frame
            tot = 0.0
            for f in frames:
                vals = (f.get("data") or {}).get("values") or []
                if len(vals) >= 2 and all(isinstance(x, (int, float)) for x in vals[-1] or []):
                    tot += sum(vals[-1] or [])
            err = res.get("error")
        except Exception as e:  # noqa: BLE001
            frames, rows, tot, err = [], 0, 0, f"{type(e).__name__}: {str(e)[:160]}"
        has = rows > 0 and not err
        ok += has
        print(json.dumps({"panel": p["id"], "type": p["type"], "title": p["title"], "series": len(frames), "rows": rows,
                          "sum": round(tot, 1), "error": err, "has_data": has}, ensure_ascii=False))
print(json.dumps({"summary": True, "queries": total, "with_data": ok}))
