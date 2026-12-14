"""Tải log từ Loki (chạy trên cp-01: kubectl get --raw qua API server proxy, không mở cổng Loki ra ngoài).

  python3 loki_dump.py QUERY START END [LIMIT_PER_PAGE]  → mỗi dòng: {"ts": ns, "labels": {...}, "line": "<log gốc>"}
  START/END: RFC 3339 hoặc giây Unix. Phân trang tiến (direction=forward) tới khi hết.
"""
import json
import subprocess
import sys
import urllib.parse
from datetime import datetime

BASE = "/api/v1/namespaces/observability/services/loki:3100/proxy/loki/api/v1/query_range"


def ns(t: str) -> int:
    if t.isdigit():
        return int(t) * 10**9
    return int(datetime.fromisoformat(t.replace("Z", "+00:00")).timestamp()) * 10**9


def main() -> None:
    query, start, end = sys.argv[1], ns(sys.argv[2]), ns(sys.argv[3])
    limit = int(sys.argv[4]) if len(sys.argv) > 4 else 5000
    seen: set[tuple] = set()
    while start < end:
        qs = urllib.parse.urlencode({"query": query, "start": start, "end": end, "limit": limit, "direction": "forward"})
        raw = subprocess.run(["kubectl", "get", "--raw", f"{BASE}?{qs}"], check=True, capture_output=True).stdout
        res = json.loads(raw)["data"]["result"]
        rows = sorted(((int(ts), s["stream"], line) for s in res for ts, line in s["values"]), key=lambda x: x[0])
        if not rows:
            break
        new = 0
        for ts, labels, line in rows:
            k = (ts, line)
            if k in seen:
                continue
            seen.add(k)
            new += 1
            print(json.dumps({"ts": ts, "labels": labels, "line": line}, ensure_ascii=False))
        if len(rows) < limit or new == 0:
            break
        start = rows[-1][0]   # trang sau bắt đầu từ mốc cuối (trùng lặp được lọc bằng seen)


if __name__ == "__main__":
    main()
