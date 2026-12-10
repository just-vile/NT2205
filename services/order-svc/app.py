"""order-svc (GĐ3) — nhận đơn từ gateway qua mTLS, gọi payment-svc theo một trong hai đường:

  route "direct" (Track C): mTLS thẳng tới payment-svc (https://payment-svc-mtls.shop.svc:8443), đòi server
           có đúng SPIFFE ID của payment-svc. payment-svc đang ở 0 pod → wake qua Kourier rồi thử lại.
  route "proxy"  (Track D): mTLS tới gateway (đòi đúng ID gateway); gateway kết thúc TLS và chuyển tiếp qua
           Kourier/activator/queue-proxy (HTTP) tới payment-svc. Danh tính order-svc đi theo request bằng
           chữ ký RFC 9421 (khóa X.509-SVID) + JWT-SVID aud = payment-svc.
  Cả hai đường đều ký request; X-User (người dùng thay mặt — GĐ4 thay bằng token ủy quyền) nằm trong chữ ký.

Endpoint nghiệp vụ chỉ trên listener mTLS (:8443), caller phải là gateway (allowed_callers trong registry).
"""
from __future__ import annotations

import json
import os
import secrets

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from trustkit import events, server
from trustkit.client import Caller, Route as Dest
from trustkit.service import Runtime, Unauthenticated, now_iso, unauthenticated_response

rt = Runtime("order-svc")
reg = rt.registry
pay, gw = reg.services["payment-svc"], reg.services["gateway"]
ROUTES = {
    "direct": Dest("payment-direct", f"https://{pay.endpoint}", pay.spiffe_id, pay.logical_uri, pay.spiffe_id,
                   wake_url=pay.wake_url),
    "proxy": Dest("payment-via-gateway", f"https://{gw.endpoint}", gw.spiffe_id, pay.logical_uri, pay.spiffe_id),
}
DEFAULT_ROUTE = os.environ.get("PAYMENT_ROUTE", "direct")
caller = Caller(rt.source, rt.contexts)
ORDERS: dict[str, dict] = {}


async def create_order(request: Request):
    try:
        auth = await rt.authenticate(request, require_signature=False, require_mtls=True, verify_signature=False)
    except Unauthenticated as e:
        return unauthenticated_response(e)
    try:
        data = json.loads(await request.body() or b"null")
        item, amount = str(data["item"])[:64], int(data["amount"])
        route = data.get("route", DEFAULT_ROUTE)
        if route not in ROUTES or amount <= 0:
            raise ValueError
    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
        return JSONResponse({"error": "bad_request"}, status_code=400)
    user = request.headers.get("x-user", "anonymous")[:64]
    oid = "o-" + secrets.token_hex(6)
    order = {"order_id": oid, "item": item, "amount": amount, "currency": data.get("currency", "VND"),
             "user": user, "received_from": auth.caller, "route": route, "created_at": now_iso()}
    hdr = {"x-user": user}
    if request.headers.get("traceparent"):
        hdr["traceparent"] = request.headers["traceparent"]
    try:
        r = await caller.request(ROUTES[route], "POST", "/payments", headers=hdr,
                                 json={"order_id": oid, "amount": amount, "currency": order["currency"]})
        order["payment_status"] = r.status_code
        order["payment"] = r.json() if r.headers.get("content-type", "").startswith("application/json") else r.text[:200]
    except (httpx.HTTPError, OSError) as e:
        order["payment_status"] = 0
        order["payment_error"] = f"{type(e).__name__}: {e}"[:300]
        events.emit("call_failed", route=route, error=order["payment_error"])
    ORDERS[oid] = order
    return JSONResponse(order, status_code=201 if order["payment_status"] == 201 else 502)


async def get_order(request: Request):
    try:
        await rt.authenticate(request, require_signature=False, require_mtls=True, verify_signature=False)
    except Unauthenticated as e:
        return unauthenticated_response(e)
    rec = ORDERS.get(request.path_params["oid"])
    return JSONResponse(rec) if rec else JSONResponse({"error": "not_found"}, status_code=404)


app = Starlette(routes=[Route("/orders", create_order, methods=["POST"]),
                        Route("/orders/{oid}", get_order, methods=["GET"])])
health = Starlette(routes=rt.health_routes())


def main() -> None:
    rt.start()
    ctxs = rt.server_contexts()
    server.run([(app, 8443, ctxs.base), (health, 8080, None)], on_started=lambda: setattr(rt, "listening", True))


if __name__ == "__main__":
    main()
