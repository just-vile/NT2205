"""gateway (GĐ3) — proxy KẾT THÚC TLS cho đường Track D.

  order-svc ══mTLS (SVID order-svc ↔ SVID gateway, exact ID)══▶ gateway :8443
            ──HTTP──▶ Kourier (kourier-internal) ──▶ activator ──▶ queue-proxy ──▶ payment-svc :8080

Sau gateway, request đi qua các proxy HTTP của Knative: không còn mTLS đầu cuối. Gateway KHÔNG xác thực thay
payment-svc và không thêm header danh tính nào; nó chỉ kiểm caller của route (exact ID ở handshake + theo
route), bỏ header hop-by-hop, thêm Via/Forwarded (không được ký) rồi chuyển nguyên method, path, header và
body. payment-svc tự kiểm chữ ký RFC 9421 + JWT-SVID của order-svc. Một gateway bị chiếm vì thế chỉ có thể
chặn/trì hoãn request, không sửa hay phát lại được (AT-06, AT-07).

Route lấy từ registry: services.gateway.routes = [{prefix, upstream, allowed_callers}].
"""
from __future__ import annotations

import time

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from trustkit import events, server
from trustkit.service import Runtime, Unauthenticated, trace_id, unauthenticated_response

rt = Runtime("gateway")
reg = rt.registry
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
       "transfer-encoding", "upgrade", "host", "content-length"}
ROUTES = []
for r in rt.me.routes:
    up = reg.services[r["upstream"]]
    ROUTES.append({"prefix": r["prefix"], "upstream": r["upstream"], "url": up.proxy_endpoint.rstrip("/"),
                   "allowed": {reg.id(c) for c in r.get("allowed_callers", [])}})
upstream = httpx.AsyncClient(timeout=90, trust_env=False, follow_redirects=False)


async def proxy(request: Request):
    path = request.url.path
    route = next((r for r in ROUTES if path == r["prefix"] or path.startswith(r["prefix"].rstrip("/") + "/")), None)
    if route is None:
        return JSONResponse({"error": "no_route"}, status_code=404)
    try:
        auth = await rt.authenticate(request, require_signature=False, require_mtls=True, verify_signature=False)
    except Unauthenticated as e:
        return unauthenticated_response(e)
    if auth.caller not in route["allowed"]:
        events.emit("authn", layer="route", role="server", decision="deny", reason="route_caller_not_allowed",
                    caller=auth.caller, route=route["prefix"], path=path, trace_id=trace_id(request))
        return JSONResponse({"error": "forbidden", "reason": "route_caller_not_allowed"}, status_code=403)
    body = await request.body()
    headers = [(k, v) for k, v in request.headers.items() if k.lower() not in HOP]
    headers.append(("via", "1.1 gateway.edge"))
    headers.append(("forwarded", f'by="{rt.me.spiffe_id}";proto=https'))
    qs = request.url.query
    url = route["url"] + path + (("?" + qs) if qs else "")
    t0 = time.perf_counter()
    try:
        up = await upstream.request(request.method, url, headers=headers, content=body)
    except httpx.HTTPError as e:
        events.emit("proxy_error", route=route["prefix"], error=f"{type(e).__name__}: {e}"[:200])
        return JSONResponse({"error": "bad_gateway"}, status_code=502)
    events.emit("proxied", route=route["prefix"], upstream=route["upstream"], caller=auth.caller,
                method=request.method, path=path, status=up.status_code,
                ms=round((time.perf_counter() - t0) * 1000, 1), trace_id=trace_id(request))
    out = {k: v for k, v in up.headers.items() if k.lower() not in HOP}
    return Response(up.content, status_code=up.status_code, headers=out)


app = Starlette(routes=[Route("/{path:path}", proxy, methods=["GET", "POST", "PUT", "DELETE", "PATCH"])])
health = Starlette(routes=rt.health_routes())


def main() -> None:
    rt.start()
    ctxs = rt.server_contexts()
    server.run([(app, 8443, ctxs.base), (health, 8080, None)], on_started=lambda: setattr(rt, "listening", True))


if __name__ == "__main__":
    main()
