"""Gọi service khác qua mTLS (exact SPIFFE ID bên bị gọi) và ký request RFC 9421.

`Route` = một đích: URL thật (mTLS tới pod, hoặc tới gateway), ID mong đợi của bên đầu kia của kênh TLS,
URI logic + audience của bên nhận cuối cùng (cho chữ ký và JWT-SVID). Khi SVID xoay vòng, route dựng client
httpx mới (SSLContext mới); client cũ đóng sau 60 s để request đang chạy kết thúc.

`wake_url`: payment-svc chạy trên Knative và có thể đang ở 0 pod. Đường mTLS trực tiếp đi thẳng tới pod
(Service thường, cổng 8443) nên không qua activator của Knative: khi không có endpoint → connection refused
→ gọi wake_url qua Kourier (chỉ /healthz, không dữ liệu) để Knative bật pod, rồi thử lại một lần.
"""
from __future__ import annotations

import asyncio
import json as jsonlib
import time
from dataclasses import dataclass

import httpx

from . import events, httpsig
from .tls import ClientContexts, PeerInfo


def peer_of(resp: httpx.Response) -> PeerInfo | None:
    """Danh tính server đã kiểm của kết nối trả response (async: ssl_object = SpiffeSSLObject;
    sync: socket = SpiffeSSLSocket)."""
    stream = resp.extensions.get("network_stream")
    if stream is None:
        return None
    for key in ("ssl_object", "socket"):
        peer = getattr(stream.get_extra_info(key), "spiffe_peer", None)
        if peer is not None:
            return peer
    return None


@dataclass
class Route:
    name: str
    base_url: str              # https://payment-svc-mtls.shop.svc:8443 | https://gateway.edge.svc:8443
    expected_server: str       # SPIFFE ID của đầu kia kênh TLS
    logical_base: str          # URI logic của bên nhận cuối (cho @target-uri)
    audience: str              # SPIFFE ID của bên nhận cuối (aud của JWT-SVID)
    wake_url: str | None = None
    timeout: float = 15.0
    connect_timeout: float = 3.0   # ClusterIP không có endpoint: kube-proxy DROP (không REJECT) → phải hết giờ nhanh


class Caller:
    def __init__(self, source, contexts: ClientContexts | None = None):
        self.source = source
        self.contexts = contexts or ClientContexts(source)
        self._clients: dict[int, httpx.AsyncClient] = {}

    def _client(self, route: Route) -> httpx.AsyncClient:
        ctx = self.contexts.for_peers(route.expected_server)
        c = self._clients.get(id(ctx))
        if c is None:
            c = httpx.AsyncClient(verify=ctx, timeout=httpx.Timeout(route.timeout, connect=route.connect_timeout),
                                  trust_env=False, http2=False)
            for k, old in list(self._clients.items()):  # context cũ (SVID cũ): đóng sau khi request đang chạy xong
                del self._clients[k]
                asyncio.get_running_loop().call_later(60, lambda o=old: asyncio.ensure_future(o.aclose()))
            self._clients[id(ctx)] = c
        return c

    def build(self, route: Route, method: str, path: str, *, json=None, content: bytes | None = None,
              headers=None, sign=True, jwt_audience: str | None = None) -> tuple[dict, bytes]:
        body = content if content is not None else b"" if json is None else \
            jsonlib.dumps(json, separators=(",", ":")).encode()
        h = {k.lower(): v for k, v in (headers or {}).items()}
        if json is not None:
            h["content-type"] = "application/json"
        if sign:
            svid = self.source.current()
            token = self.source.fetch_jwt_svid(jwt_audience or route.audience)
            h = httpsig.sign(svid, method=method, target_uri=route.logical_base.rstrip("/") + path,
                             headers=h, body=body, jwt_svid=token)
        return h, body

    async def request(self, route: Route, method: str, path: str, **kw) -> httpx.Response:
        h, body = self.build(route, method, path, **kw)
        url = route.base_url.rstrip("/") + path
        t0 = time.perf_counter()
        try:
            r = await self._client(route).request(method, url, headers=h, content=body)
        except (httpx.ConnectError, httpx.ConnectTimeout) as e:
            if not route.wake_url:
                raise
            events.emit("route_wake", route=route.name, error=str(e)[:160], wake_url=route.wake_url)
            async with httpx.AsyncClient(timeout=90, trust_env=False) as w:
                wr = await w.get(route.wake_url)
            events.emit("route_woken", route=route.name, status=wr.status_code,
                        ms=round((time.perf_counter() - t0) * 1000, 1))
            # Pod Ready nhưng kube-proxy có thể chưa cài DNAT cho endpoint mới; một SYN bị DROP trước đó để lại
            # conntrack không NAT cho đúng 5-tuple đó. Mỗi lần thử là một kết nối mới (cổng nguồn mới).
            for attempt in range(1, 8):
                h, body = self.build(route, method, path, **kw)  # nonce mới cho mỗi lần gửi
                try:
                    r = await self._client(route).request(method, url, headers=h, content=body)
                    break
                except (httpx.ConnectError, httpx.ConnectTimeout) as e2:
                    events.emit("route_retry", route=route.name, attempt=attempt, error=str(e2)[:120])
                    if attempt == 7:
                        raise
                    await asyncio.sleep(1)
        p = peer_of(r)
        events.emit("call", route=route.name, method=method, path=path, status=r.status_code,
                    ms=round((time.perf_counter() - t0) * 1000, 1), server_spiffe_id=p.spiffe_id if p else None,
                    server_serial=p.serial if p else None, tls=p.tls_version if p else None,
                    local_serial=self.source.current().serial)
        return r
