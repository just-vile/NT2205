"""payment-svc (GĐ3) — chạy trên Knative Serving, hai đường vào:

  :8443 mTLS (Track C, "đường trực tiếp")   Service thường `payment-svc-mtls` chọn pod Knative, cổng 8443.
        Chỉ peer có SPIFFE ID trong allowed_callers (order-svc) qua được handshake. Nếu request có chữ ký
        RFC 9421 thì chữ ký cũng được kiểm và bên ký phải trùng peer mTLS.
  :8080 HTTP (Track D, "đường có proxy")    cổng Knative: Kourier → activator → queue-proxy → app. Các proxy
        này kết thúc HTTP nên không có danh tính transport; POST/GET /payments BẮT BUỘC chữ ký RFC 9421 +
        JWT-SVID (aud = payment-svc) của order-svc. /healthz, /svid… công khai (readiness của Knative).

Lưu trữ trong RAM ở GĐ3 (PostgreSQL + envelope encryption ở GĐ5); phân quyền OPA ở GĐ4.
"""
from __future__ import annotations

import json
import secrets

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from trustkit import events, server
from trustkit.service import Runtime, Unauthenticated, now_iso, unauthenticated_response

rt = Runtime("payment-svc")
PAYMENTS: dict[str, dict] = {}


def _validate(data) -> dict:
    if not isinstance(data, dict):
        raise ValueError("body must be a JSON object")
    oid, amount, cur = data.get("order_id"), data.get("amount"), data.get("currency", "VND")
    if not isinstance(oid, str) or not 1 <= len(oid) <= 64:
        raise ValueError("order_id")
    if not isinstance(amount, int) or isinstance(amount, bool) or not 0 < amount <= 10**12:
        raise ValueError("amount")
    if not isinstance(cur, str) or len(cur) != 3:
        raise ValueError("currency")
    return {"order_id": oid, "amount": amount, "currency": cur}


async def create_payment(request: Request):
    tls = bool(getattr(request.state, "tls", False))
    try:
        auth = await rt.authenticate(request, require_signature=not tls)
    except Unauthenticated as e:
        return unauthenticated_response(e)
    try:
        data = _validate(json.loads(await request.body() or b"null"))
    except (ValueError, json.JSONDecodeError) as e:
        return JSONResponse({"error": "bad_request", "field": str(e)[:40]}, status_code=400)
    pid = "p-" + secrets.token_hex(8)
    rec = {"payment_id": pid, **data, "user": request.headers.get("x-user"), "caller": auth.caller,
           "authn": auth.method, "transport_peer": auth.transport_peer, "created_at": now_iso(),
           "served_by": events.META.get("pod"), "server_svid_serial": rt.source.current().serial}
    PAYMENTS[pid] = rec
    events.emit("payment_created", payment_id=pid, order_id=data["order_id"], caller=auth.caller, authn=auth.method)
    return JSONResponse(rec, status_code=201)


async def get_payment(request: Request):
    tls = bool(getattr(request.state, "tls", False))
    try:
        await rt.authenticate(request, require_signature=not tls)
    except Unauthenticated as e:
        return unauthenticated_response(e)
    rec = PAYMENTS.get(request.path_params["pid"])
    return JSONResponse(rec, status_code=200) if rec else JSONResponse({"error": "not_found"}, status_code=404)


app = Starlette(routes=[Route("/payments", create_payment, methods=["POST"]),
                        Route("/payments/{pid}", get_payment, methods=["GET"]), *rt.health_routes()])


def main() -> None:
    rt.start()
    ctxs = rt.server_contexts()
    server.run([(app, 8443, ctxs.base), (app, 8080, None)], on_started=lambda: setattr(rt, "listening", True))


if __name__ == "__main__":
    main()
