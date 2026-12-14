"""order-svc — nhận đơn từ gateway qua mTLS, thay mặt người dùng gọi payment-svc (GĐ3 Track C/D + GĐ4 Track E/F).

Một request POST /orders:
  1. Xác thực bên gọi (mTLS, exact ID trong registry) — GĐ3.
  2. Token người dùng: Authorization: Bearer <access token Keycloak>, aud chứa SPIFFE ID của order-svc.
  3. PEP → OPA: (gateway, order-svc/orders, create, scope orders:create, tenant) — Track E.
  4. Đổi token ở STS (RFC 8693, mTLS tới đúng ID sts): subject_token = token người dùng, actor_token =
     JWT-SVID của order-svc (aud = sts), audience = payment-svc, scope = payments:create — Track F.
     Token người dùng KHÔNG BAO GIỜ được chuyển tiếp tới payment-svc (AT-10).
  5. Gọi payment-svc với Authorization: Bearer <token ủy quyền> theo một trong hai đường:
       "direct" (Track C): mTLS thẳng tới payment-svc (wake qua Kourier khi 0 pod);
       "proxy"  (Track D): mTLS tới gateway → Kourier → payment-svc, chữ ký RFC 9421 phủ cả Authorization.
     Token gắn với chứng chỉ của order-svc (cnf.x5t#S256), chỉ dùng một lần (jti), sống 2 phút.

Endpoint nghiệp vụ chỉ trên listener mTLS (:8443).

GĐ5: đơn hàng lưu ở PostgreSQL `shop.orders` bằng user động `database/creds/order-svc` (Vault, đăng nhập bằng
JWT-SVID; chỉ SELECT/INSERT bảng orders — không đọc được payments). Không còn dict trong RAM: replica nào cũng
đọc được đơn. Không có connection string/mật khẩu tĩnh.
"""
from __future__ import annotations

import json
import os
import secrets
from urllib.parse import urlencode

import httpx
import psycopg
from psycopg.types.json import Jsonb
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from trustkit import events, server
from trustkit.client import Caller, Route as Dest
from trustkit.service import (InvalidToken, Runtime, Unauthenticated, bearer, forbidden_response,
                              invalid_token_response, now_iso, trace_id, unauthenticated_response)
from trustkit.sts import GRANT, TT_ACCESS, TT_JWT

rt = Runtime("order-svc")
reg = rt.registry
pay, gw, sts = reg.services["payment-svc"], reg.services["gateway"], reg.services["sts"]
ROUTES = {
    "direct": Dest("payment-direct", f"https://{pay.endpoint}", pay.spiffe_id, pay.logical_uri, pay.spiffe_id,
                   wake_url=pay.wake_url),
    "proxy": Dest("payment-via-gateway", f"https://{gw.endpoint}", gw.spiffe_id, pay.logical_uri, pay.spiffe_id),
}
STS = Dest("sts", f"https://{sts.endpoint}", sts.spiffe_id, sts.logical_uri, sts.spiffe_id)
DEFAULT_ROUTE = os.environ.get("PAYMENT_ROUTE", "direct")
caller = Caller(rt.source, rt.contexts)


PAYMENT_REF_KEYS = ("payment_id", "created_at", "policy_version")


def stored_doc(order: dict) -> dict:
    """Bản lưu DB của đơn: CHỈ tham chiếu thanh toán (payment_id, kek_version…), không chép phản hồi của payment-svc
    (amount/currency/user/subject của thanh toán chỉ nằm trong shop.payments, mã hóa phong bì — GĐ5)."""
    doc = {k: v for k, v in order.items() if k != "payment"}
    pay = order.get("payment")
    if isinstance(pay, dict):
        doc["payment"] = {**{k: pay.get(k) for k in PAYMENT_REF_KEYS if k in pay},
                          "kek_version": (pay.get("storage") or {}).get("kek_version")}
    elif pay is not None:
        doc["payment"] = {"error": str(pay)[:200]}
    return doc


async def save_order(order: dict) -> str | None:
    """INSERT shop.orders; trả user DB đã ghi (created_by) hoặc None nếu DB lỗi (đơn vẫn trả về, có cờ)."""
    async def ins(conn):
        cur = await conn.execute(
            "INSERT INTO shop.orders (order_id, tenant, subject, doc) VALUES (%s,%s,%s,%s) RETURNING created_by",
            (order["order_id"], order["tenant"], order["subject"], Jsonb(stored_doc(order))))
        return (await cur.fetchone())[0]
    try:
        return await rt.db.run(ins)
    except (psycopg.Error, OSError) as e:
        events.emit("dependency_error", reason="db_error", detail=f"{type(e).__name__}: {e}"[:200],
                    order_id=order["order_id"])
        return None


async def load_order(oid: str) -> dict | None:
    async def q(conn):
        cur = await conn.execute("SELECT doc, created_by FROM shop.orders WHERE order_id = %s", (oid,))
        return await cur.fetchone()
    row = await rt.db.run(q)
    return {**row[0], "db_user_created": row[1]} if row else None


async def _authn_user(request: Request):
    auth = await rt.authenticate(request, require_signature=False, require_mtls=True, verify_signature=False)
    user = await rt.user_token(request, auth)
    return auth, user


async def exchange(user_token: str, scope: str, tid: str | None) -> tuple[int, dict]:
    """RFC 8693 tại sts. Trả (HTTP status, body JSON); không log token."""
    form = {"grant_type": GRANT, "subject_token": user_token, "subject_token_type": TT_ACCESS,
            "actor_token": rt.source.fetch_jwt_svid(sts.spiffe_id), "actor_token_type": TT_JWT,
            "audience": pay.spiffe_id, "scope": scope}
    hdr = {"content-type": "application/x-www-form-urlencoded"}
    if tid:
        hdr["traceparent"] = f"00-{tid}-{secrets.token_hex(8)}-01"
    r = await caller.request(STS, "POST", "/token", content=urlencode(form).encode(), headers=hdr, sign=False)
    try:
        body = r.json()
    except ValueError:
        body = {"error": "bad_response", "text": r.text[:200]}
    events.emit("token_exchange", status=r.status_code, audience=pay.spiffe_id, scope=scope,
                granted_scope=body.get("scope"), error=body.get("error"), reason=body.get("error_description"),
                expires_in=body.get("expires_in"), trace_id=tid)
    return r.status_code, body


async def create_order(request: Request):
    try:
        auth, user = await _authn_user(request)
    except Unauthenticated as e:
        return unauthenticated_response(e)
    except InvalidToken as e:
        return invalid_token_response(e)
    dec = await rt.authorize(request, auth, resource={"service": "order-svc", "type": "orders"}, action="create",
                             user=user)
    if not dec.allow:
        return forbidden_response(dec)
    try:
        data = json.loads(await request.body() or b"null")
        item, amount = str(data["item"])[:64], int(data["amount"])
        route = data.get("route", DEFAULT_ROUTE)
        if route not in ROUTES or amount <= 0:
            raise ValueError
    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
        return JSONResponse({"error": "bad_request"}, status_code=400)
    tid = trace_id(request)
    oid = "o-" + secrets.token_hex(6)
    order = {"order_id": oid, "item": item, "amount": amount, "currency": data.get("currency", "VND"),
             "user": user.username, "subject": user.sub, "tenant": user.tenant, "received_from": auth.caller,
             "route": route, "created_at": now_iso(), "policy_version": dec.policy_version}
    # Track F: đổi token người dùng lấy token ủy quyền hẹp (aud = payment-svc, scope payments:create, 2 phút)
    try:
        st, tb = await exchange(bearer(request), "payments:create", tid)
    except (httpx.HTTPError, OSError) as e:
        st, tb = 0, {"error": "sts_unreachable", "error_description": f"{type(e).__name__}: {e}"[:200]}
    if st != 200 or "access_token" not in tb:
        order.update(payment_status=0, delegation_error=tb.get("error"), delegation_reason=tb.get("error_description"))
        order["db_user"] = await save_order(order)
        return JSONResponse(order, status_code=502 if st in (0, 503) else 403)
    order["delegation"] = {"scope": tb.get("scope"), "expires_in": tb.get("expires_in")}
    hdr = {"authorization": f"Bearer {tb['access_token']}"}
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
        events.emit("call_failed", route=route, error=order["payment_error"], trace_id=tid)
    order["db_user"] = await save_order(order)
    events.emit("order_created", order_id=oid, subject=user.sub, subject_username=user.username,
                tenant=user.tenant, route=route, payment_status=order["payment_status"], db_user=order["db_user"],
                trace_id=tid)
    return JSONResponse(order, status_code=201 if order["payment_status"] == 201 else 502)


async def get_order(request: Request):
    try:
        auth, user = await _authn_user(request)
    except Unauthenticated as e:
        return unauthenticated_response(e)
    except InvalidToken as e:
        return invalid_token_response(e)
    try:
        rec = await load_order(request.path_params["oid"])
    except (psycopg.Error, OSError) as e:
        events.emit("dependency_error", reason="db_error", detail=f"{type(e).__name__}: {e}"[:200])
        return JSONResponse({"error": "temporarily_unavailable", "reason": "db_error"}, status_code=503)
    dec = await rt.authorize(request, auth, action="read", user=user,
                             resource={"service": "order-svc", "type": "orders", "id": request.path_params["oid"],
                                       "owner_tenant": rec.get("tenant") if rec else None})
    if not dec.allow:
        return forbidden_response(dec)
    return JSONResponse(rec) if rec else JSONResponse({"error": "not_found"}, status_code=404)


app = Starlette(routes=[Route("/orders", create_order, methods=["POST"]),
                        Route("/orders/{oid}", get_order, methods=["GET"])])
health = Starlette(routes=rt.health_routes())


def main() -> None:
    rt.start()
    ctxs = rt.server_contexts()
    server.run([(app, 8443, ctxs.base), (health, 8080, None)], on_started=rt.on_started, on_shutdown=rt.on_shutdown)


if __name__ == "__main__":
    main()
