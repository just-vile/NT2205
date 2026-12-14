"""Điểm neo audit (GĐ5, M12): ký đầu chuỗi băm bằng Ed25519 trong Vault Transit, theo đợt.

Mỗi `every` bản ghi mới hoặc `interval_s` giây (nếu có bản ghi mới kể từ điểm neo trước), và một lần khi tắt:
  payload = JCS({v, spiffe_id, boot_id, seq: N, hash: h_N, ts})  → transit/sign/audit-anchor-<service>
  sự kiện `audit_anchor` {anchor_seq: N, anchor_hash, anchor_ts, key_name, key_version, signature}
Sự kiện này cũng nằm trong chuỗi (seq N+1…). Vault lỗi/sealed → `audit_anchor_error`, thử lại ở chu kỳ sau;
service vẫn chạy, các bản ghi vẫn được nối chuỗi (điểm neo kế tiếp sẽ phủ chúng).
"""
from __future__ import annotations

import asyncio
import time

from . import audit, events


class Anchorer:
    def __init__(self, sign, key_name: str, *, every: int = 100, interval_s: float = 60.0, tick_s: float = 2.0):
        self.sign, self.key_name = sign, key_name       # sign(key, bytes) → (version, sig_b64) — async
        self.every, self.interval_s, self.tick_s = every, interval_s, tick_s
        self.last_seq = 0
        self.last_at = time.monotonic()
        self.anchors = 0
        self._task: asyncio.Task | None = None

    async def anchor_now(self, reason: str) -> bool:
        snap = events.snapshot()
        if snap is None:
            return False
        sid, boot, seq, h = snap
        if seq <= self.last_seq:
            return False
        ts = events.iso(time.time())
        payload = audit.anchor_payload(sid, boot, seq, h, ts)
        t0 = time.perf_counter()
        try:
            ver, sig = await self.sign(self.key_name, payload)
        except Exception as e:  # noqa: BLE001 — Vault không trả lời: không chặn service
            events.emit("audit_anchor_error", key_name=self.key_name, anchor_seq=seq, error=type(e).__name__,
                        detail=str(e)[:200], trigger=reason)
            return False
        covered = seq - self.last_seq
        self.last_seq, self.last_at = seq, time.monotonic()
        self.anchors += 1
        events.emit("audit_anchor", anchor_seq=seq, anchor_hash=h, anchor_ts=ts, key_name=self.key_name,
                    key_version=ver, signature=sig, trigger=reason, records_covered=covered,
                    sign_ms=round((time.perf_counter() - t0) * 1000, 1))
        # bản thân sự kiện neo (seq+1) đã nằm trong chuỗi; không tính là "bản ghi mới" cần neo
        self.last_seq = seq + 1
        return True

    async def _loop(self) -> None:
        while True:
            await asyncio.sleep(self.tick_s)
            snap = events.snapshot()
            if snap is None:
                continue
            pending = snap[2] - self.last_seq
            if pending >= self.every:
                await self.anchor_now("count")
            elif pending > 0 and time.monotonic() - self.last_at >= self.interval_s:
                await self.anchor_now("interval")

    def start(self) -> None:
        if self._task is None:
            self._task = asyncio.get_running_loop().create_task(self._loop())

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            self._task = None
        await self.anchor_now("shutdown")
