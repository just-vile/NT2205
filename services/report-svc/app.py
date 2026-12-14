"""report-svc (GĐ3 + GĐ4) — dịch vụ đối chứng: có SVID hợp lệ của chính nó nhưng không có quyền với payment-svc.

Trong test âm, chính SVID này được dùng để thử giả làm order-svc (AT-04) và để ký request bằng khóa của nó
(AT-06). GĐ4: payment-svc XÁC THỰC được report-svc (workload đã đăng ký) nhưng OPA từ chối
`caller_not_permitted` kèm policy_version (AT-08). Endpoint nghiệp vụ duy nhất: GET /reports/summary qua mTLS,
caller = gateway với token người dùng có scope reports:read (PEP → OPA).

GĐ5 — đối chứng least privilege cho khóa và dữ liệu (AT-12):
  * Vault role report-svc: chỉ `database/creds/report-svc` + ký điểm neo audit của chính nó. KHÔNG có quyền nào
    trên `payments-kek` (encrypt/decrypt/rewrap → 403) và không xin được credential DB của service khác.
  * User DB động thuộc nhóm report_ro: chỉ SELECT hai view tổng hợp (shop.payments_daily, shop.orders_daily) —
    không đọc được bảng payments/orders (permission denied), không thấy ciphertext/wdek.
"""
from __future__ import annotations

import psycopg
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from trustkit import events, server
from trustkit.service import (InvalidToken, Runtime, Unauthenticated, forbidden_response, invalid_token_response,
                              now_iso, unauthenticated_response)

rt = Runtime("report-svc")


async def summary(request: Request):
    try:
        auth = await rt.authenticate(request, require_signature=False, require_mtls=True, verify_signature=False)
        user = await rt.user_token(request, auth)
    except Unauthenticated as e:
        return unauthenticated_response(e)
    except InvalidToken as e:
        return invalid_token_response(e)
    dec = await rt.authorize(request, auth, resource={"service": "report-svc", "type": "reports"}, action="read",
                             user=user)
    if not dec.allow:
        return forbidden_response(dec)

    async def q(conn):
        out = {}
        for view in ("payments_daily", "orders_daily"):
            cur = await conn.execute(f"SELECT * FROM shop.{view} WHERE tenant = %s ORDER BY day DESC LIMIT 7",
                                     (user.tenant,))
            cols = [d.name for d in cur.description]
            out[view] = [{k: (v.isoformat() if hasattr(v, "isoformat") else v) for k, v in zip(cols, r)}
                         for r in await cur.fetchall()]
        cur = await conn.execute("SELECT current_user")
        out["db_user"] = (await cur.fetchone())[0]
        return out
    try:
        data = await rt.db.run(q)
    except (psycopg.Error, OSError) as e:
        events.emit("dependency_error", reason="db_error", detail=f"{type(e).__name__}: {e}"[:200])
        return JSONResponse({"error": "temporarily_unavailable", "reason": "db_error"}, status_code=503)
    return JSONResponse({"report": "daily-summary", **data, "generated_at": now_iso(), "caller": auth.caller,
                         "tenant": user.tenant, "policy_version": dec.policy_version})


app = Starlette(routes=[Route("/reports/summary", summary, methods=["GET"])])
health = Starlette(routes=rt.health_routes())


def main() -> None:
    rt.start()
    ctxs = rt.server_contexts()
    server.run([(app, 8443, ctxs.base), (health, 8080, None)], on_started=rt.on_started, on_shutdown=rt.on_shutdown)


if __name__ == "__main__":
    main()
