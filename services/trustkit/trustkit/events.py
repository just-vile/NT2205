"""Sự kiện JSON một dòng trên stdout (kubectl logs → Loki). Không bao giờ ghi khóa riêng, JWT, chữ ký.

Trường chung: ts, event, service, pod, namespace, node. Sự kiện xác thực (D3) dùng `event = "authn"` với
layer (tls | httpsig | jwt | transport), decision (allow | deny), reason (mã ổn định), detail.
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time
from datetime import datetime, timezone

SERVICE = os.environ.get("SERVICE", "unknown")
META = {k: os.environ.get(v, "") for k, v in
        {"pod": "POD_NAME", "namespace": "POD_NAMESPACE", "node": "NODE_NAME"}.items()}
_lock = threading.Lock()
_sink = sys.stdout


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def emit(event: str, **kw) -> dict:
    rec = {"ts": iso(time.time()), "event": event, "service": SERVICE, **META, **kw}
    line = json.dumps(rec, ensure_ascii=False, default=str)
    with _lock:
        print(line, file=_sink, flush=True)
    return rec


def set_sink(stream) -> None:
    """Cho test thu sự kiện vào bộ nhớ."""
    global _sink
    _sink = stream
