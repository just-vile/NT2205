"""Sự kiện JSON một dòng trên stdout (kubectl logs → Alloy → Loki). Không bao giờ ghi khóa riêng, JWT, chữ ký
token, mật khẩu DB hay DEK.

Trường chung: ts, event, service, pod, namespace, node. Sự kiện xác thực (D3) dùng `event = "authn"` với
layer (tls | httpsig | jwt | transport), decision (allow | deny), reason (mã ổn định), detail.

GĐ5 (SR-13, CR-12) — khi service bật audit (`enable_audit`, do Runtime gọi sau khi có SVID):
  * mọi dòng có thêm `spiffe_id` và `svid_serial` (serial X.509-SVID ĐANG dùng tại thời điểm ghi);
  * mọi dòng nằm trong chuỗi băm của tiến trình (`boot_id`, `seq`, `prev_hash`, `hash` — trustkit/audit.py),
    ghi dưới cùng một khóa nên thứ tự seq = thứ tự trên stdout.
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time
from datetime import datetime, timezone
from typing import Callable

from . import audit

SERVICE = os.environ.get("SERVICE", "unknown")
META = {k: os.environ.get(v, "") for k, v in
        {"pod": "POD_NAME", "namespace": "POD_NAMESPACE", "node": "NODE_NAME"}.items()}
_lock = threading.Lock()
_sink = sys.stdout
CHAIN: audit.Chain | None = None
_serial: Callable[[], str | None] | None = None


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def enable_audit(spiffe_id: str, serial: Callable[[], str | None], boot_id: str | None = None) -> audit.Chain:
    global CHAIN, _serial
    with _lock:
        CHAIN = audit.Chain(spiffe_id, boot_id)
        _serial = serial
    return CHAIN


def emit(event: str, **kw) -> dict:
    rec = {"ts": iso(time.time()), "event": event, "service": SERVICE, **META}
    with _lock:
        rec.update(kw)
        if CHAIN is not None:
            try:
                ser = _serial() if _serial else None
            except Exception:  # noqa: BLE001 — chưa có SVID
                ser = None
            # danh tính của CHÍNH service ghi log (khóa nhóm chuỗi khi kiểm) — không để kw ghi đè
            rec.update(spiffe_id=CHAIN.spiffe_id, svid_serial=ser)
            rec = CHAIN.seal(rec)
        line = json.dumps(rec, ensure_ascii=False, default=str)
        print(line, file=_sink, flush=True)
    return rec


def snapshot() -> tuple[str, str, int, str] | None:
    """(spiffe_id, boot_id, seq, hash) của bản ghi cuối — đầu vào điểm neo."""
    with _lock:
        if CHAIN is None:
            return None
        return CHAIN.spiffe_id, CHAIN.boot_id, CHAIN.seq, CHAIN.head


def set_sink(stream) -> None:
    """Cho test thu sự kiện vào bộ nhớ."""
    global _sink
    _sink = stream


def reset_audit() -> None:
    global CHAIN, _serial
    with _lock:
        CHAIN, _serial = None, None
