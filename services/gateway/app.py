"""gateway — điểm vào của client bên ngoài và proxy KẾT THÚC TLS cho đường Track D.

Hai listener nghiệp vụ:

  :9443 TLS (GĐ4, client bên ngoài — người dùng qua `ssh -L` hoặc pod client)
        Chứng chỉ server do pki_int cấp (Secret edge/gateway-edge-tls), TLS 1.3, không đòi chứng chỉ client.
        Người dùng trình access token Keycloak (Authorization: Bearer). Gateway KHÔNG quyết định thay
        backend: chỉ đòi có Bearer rồi chuyển request qua mTLS (exact ID backend) + chữ ký RFC 9421 của
        gateway; order-svc/report-svc tự kiểm token người dùng và hỏi OPA. Tạo traceparent nếu client
        không gửi để chuỗi gọi tái dựng được từ log (D4/D5).
          /orders…  → order-svc        /reports… → report-svc

  :8443 mTLS (GĐ3, Track D)
        order-svc ══mTLS══▶ gateway ──HTTP──▶ Kourier ──▶ activator ──▶ queue-proxy ──▶ payment-svc :8080
        Gateway không xác thực thay payment-svc và không thêm header danh tính; GĐ4: PEP hỏi OPA quyền
        chuyển tiếp route (order-svc, gateway/route /payments, forward). payment-svc tự kiểm chữ ký RFC 9421
        (phủ cả Authorization = token ủy quyền) + JWT-SVID + token ủy quyền. Gateway bị chiếm chỉ có thể
        chặn/trì hoãn, không sửa/phát lại được (AT-06, AT-07).

Route lấy từ registry: services.gateway.routes = [{prefix, upstream, listener: mtls|edge}].
"""
from __future__ import annotations

import os
import secrets
import ssl
import time

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from trustkit import events, server
from trustkit.client import Caller, Route as Dest
from trustkit.service import Runtime, Unauthenticated, forbidden_response, trace_id, unauthenticated_response

rt = Runtime("gateway")
reg = rt.registry
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
       "transfer-encoding", "upgrade", "host", "content-length"}
EDGE_TLS_DIR = os.environ.get("EDGE_TLS_DIR", "/etc/nt2205/edge-tls")
EDGE_PORT = int(os.environ.get("EDGE_PORT", "9443"))
MTLS_ROUTES, EDGE_ROUTES = [], []
for r in rt.me.routes:
    up = reg.services[r["upstream"]]
    if r.get("listener", "mtls") == "edge":
        EDGE_ROUTES.append({"prefix": r["prefix"], "upstream": r["upstream"],
                            "dest": Dest(f"edge-{r['upstream']}", f"https://{up.endpoint}", up.spiffe_id,
                                         up.logical_uri, up.spiffe_id)})
    else:
        MTLS_ROUTES.append({"prefix": r["prefix"], "upstream": r["upstream"], "url": up.proxy_endpoint.rstrip("/")})
upstream = httpx.AsyncClient(timeout=90, trust_env=False, follow_redirects=False)
caller = Caller(rt.source, rt.contexts)


def _match(routes, path):
    return next((r for r in routes if path == r["prefix"] or path.startswith(r["prefix"].rstrip("/") + "/")), None)


# ------------------------------------------------------------------------------- :8443 mTLS (Track D)
async def proxy(request: Request):
    path = request.url.path
    route = _match(MTLS_ROUTES, path)
    if route is None:
        return JSONResponse({"error": "no_route"}, status_code=404)
    try:
        auth = await rt.authenticate(request, require_signature=False, require_mtls=True, verify_signature=False)
    except Unauthenticated as e:
        return unauthenticated_response(e)
    dec = await rt.authorize(request, auth, resource={"service": "gateway", "type": "route", "id": route["prefix"]},
                             action="forward", extra={"upstream": route["upstream"]})
    if not dec.allow:
        return forbidden_response(dec)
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


# ------------------------------------------------------------------------- :9443 TLS (client bên ngoài)
async def edge(request: Request):
    path = request.url.path
    route = _match(EDGE_ROUTES, path)
    if route is None:
        return JSONResponse({"error": "no_route"}, status_code=404)
    authz = request.headers.get("authorization", "")
    tp = request.headers.get("traceparent") or f"00-{secrets.token_hex(16)}-{secrets.token_hex(8)}-01"
    tid = tp.split("-")[1] if tp.count("-") == 3 else None
    client = request.client.host if request.client else None
    if not authz.lower().startswith("bearer "):
        events.emit("edge_request", route=route["prefix"], path=path, method=request.method, status=401,
                    reason="bearer_missing", client=client, trace_id=tid)
        return JSONResponse({"error": "invalid_token", "reason": "bearer_missing"}, status_code=401,
                            headers={"www-authenticate": 'Bearer realm="nt2205"'})
    body = await request.body()
    hdr = {"authorization": authz, "traceparent": tp}
    if request.headers.get("content-type"):
        hdr["content-type"] = request.headers["content-type"]
    qs = request.url.query
    t0 = time.perf_counter()
    try:
        up = await caller.request(route["dest"], request.method, path + (("?" + qs) if qs else ""), headers=hdr,
                                  content=body)
    except (httpx.HTTPError, OSError) as e:
        events.emit("edge_request", route=route["prefix"], path=path, method=request.method, status=502,
                    reason="upstream_error", error=f"{type(e).__name__}: {e}"[:200], client=client, trace_id=tid)
        return JSONResponse({"error": "bad_gateway"}, status_code=502)
    events.emit("edge_request", route=route["prefix"], upstream=route["upstream"], path=path, method=request.method,
                status=up.status_code, ms=round((time.perf_counter() - t0) * 1000, 1), client=client, trace_id=tid)
    out = {k: v for k, v in up.headers.items() if k.lower() not in HOP}
    out["traceparent"] = tp
    return Response(up.content, status_code=up.status_code, headers=out)


def edge_context() -> ssl.SSLContext | None:
    crt, key = os.path.join(EDGE_TLS_DIR, "tls.crt"), os.path.join(EDGE_TLS_DIR, "tls.key")
    if not (os.path.exists(crt) and os.path.exists(key)):
        events.emit("edge_disabled", reason="no edge TLS certificate", dir=EDGE_TLS_DIR)
        return None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.options |= ssl.OP_NO_TICKET
    ctx.load_cert_chain(crt, key)
    return ctx


METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH"]
app = Starlette(routes=[Route("/{path:path}", proxy, methods=METHODS)])
edge_app = Starlette(routes=[Route("/{path:path}", edge, methods=METHODS)])
health = Starlette(routes=rt.health_routes())


def main() -> None:
    rt.start()
    ctxs = rt.server_contexts()
    listeners = [(app, 8443, ctxs.base), (health, 8080, None)]
    ectx = edge_context()
    if ectx is not None and EDGE_ROUTES:
        listeners.append((edge_app, EDGE_PORT, ectx))
    server.run(listeners, on_started=rt.on_started, on_shutdown=rt.on_shutdown)


if __name__ == "__main__":
    main()
