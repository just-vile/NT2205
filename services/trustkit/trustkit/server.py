"""Chạy ASGI app trên listener mTLS (uvicorn) và đưa danh tính peer đã kiểm vào request.

  * `SpiffeH11Protocol.connection_made`: handshake (kể cả kiểm tra exact SPIFFE ID) đã xong khi asyncio gọi
    hàm này, nên lấy `ssl_object.spiffe_peer` gắn vào `scope["state"]["spiffe_peer"]` của mọi request
    trên kết nối đó. Listener không TLS → spiffe_peer = None.
  * `PeerExpiryMiddleware`: kết nối keep-alive có thể sống lâu hơn chứng chỉ peer; request đến sau notAfter
    của chứng chỉ đã xác thực kết nối bị trả 401 và kết nối bị đóng (AT-05 trên kết nối đang mở).
  * Không tin X-Forwarded-For / proxy headers (proxy_headers=False); không header `server`.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import signal
import time

import uvicorn
from uvicorn.protocols.http.h11_impl import H11Protocol

from . import events


class SpiffeH11Protocol(H11Protocol):
    def connection_made(self, transport) -> None:  # type: ignore[override]
        super().connection_made(transport)
        sslobj = transport.get_extra_info("ssl_object")
        peer = getattr(sslobj, "spiffe_peer", None) if sslobj is not None else None
        self.app_state = {**self.app_state, "spiffe_peer": peer, "tls": sslobj is not None}


class PeerExpiryMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            peer = (scope.get("state") or {}).get("spiffe_peer")
            if peer is not None and time.time() >= peer.not_after:
                events.emit("authn", layer="tls", role="server", decision="deny", reason="peer_cert_expired",
                            detail="request on keep-alive connection after peer notAfter",
                            peer_spiffe_id=peer.spiffe_id, serial=peer.serial, path=scope.get("path"))
                body = json.dumps({"error": "unauthenticated", "reason": "peer_cert_expired"}).encode()
                # mọi request sau notAfter trên kết nối này đều bị từ chối như vậy; client phải mở kết nối mới
                await send({"type": "http.response.start", "status": 401,
                            "headers": [(b"content-type", b"application/json"),
                                        (b"content-length", str(len(body)).encode())]})
                await send({"type": "http.response.body", "body": body})
                return
        await self.app(scope, receive, send)


class _Server(uvicorn.Server):
    @contextlib.contextmanager
    def capture_signals(self):  # tín hiệu xử lý chung cho mọi listener trong run()
        yield


def _config(app, port: int, ssl_context=None) -> uvicorn.Config:
    kw = dict(host="0.0.0.0", port=port, http=SpiffeH11Protocol, lifespan="off", log_level="warning",
              access_log=False, proxy_headers=False, server_header=False, date_header=True,
              timeout_graceful_shutdown=10, timeout_keep_alive=30)
    if ssl_context is not None:
        kw["ssl_context_factory"] = lambda config, default: ssl_context
    return uvicorn.Config(PeerExpiryMiddleware(app), **kw)


def run(listeners: list[tuple], on_started=None, on_shutdown=None) -> None:
    """listeners = [(app, port, ssl_context | None), ...] — chạy tất cả trong một event loop.
    on_started() được gọi (trong event loop) khi MỌI listener đã bind (readiness chỉ báo sẵn sàng sau đó).
    on_shutdown: coroutine function chạy sau khi mọi listener đã dừng (GĐ5: điểm neo cuối, thu hồi token Vault)."""

    async def main():
        servers = [_Server(_config(app, port, ctx)) for app, port, ctx in listeners]
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            with contextlib.suppress(NotImplementedError, RuntimeError, ValueError):  # Windows / thread phụ
                loop.add_signal_handler(sig, lambda: [setattr(s, "should_exit", True) for s in servers])

        async def started():
            while not all(s.started for s in servers):
                if any(s.should_exit for s in servers):
                    return
                await asyncio.sleep(0.05)
            for (_, port, ctx) in listeners:
                events.emit("listening", port=port, tls=ctx is not None)
            if on_started:
                on_started()

        await asyncio.gather(started(), *(s.serve() for s in servers))
        if on_shutdown is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(on_shutdown(), timeout=8)

    asyncio.run(main())
