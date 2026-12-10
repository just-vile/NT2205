"""report-svc (GĐ3) — dịch vụ đối chứng: có SVID hợp lệ của chính nó nhưng không có quyền với payment-svc.

Trong test âm, chính SVID này được dùng để thử giả làm order-svc (AT-04) và để ký request bằng khóa của nó
(AT-06). Endpoint nghiệp vụ duy nhất: GET /reports/summary qua mTLS, caller = gateway.
"""
from __future__ import annotations

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from trustkit import server
from trustkit.service import Runtime, Unauthenticated, now_iso, unauthenticated_response

rt = Runtime("report-svc")


async def summary(request: Request):
    try:
        auth = await rt.authenticate(request, require_signature=False, require_mtls=True, verify_signature=False)
    except Unauthenticated as e:
        return unauthenticated_response(e)
    return JSONResponse({"report": "daily-summary", "orders": 0, "generated_at": now_iso(), "caller": auth.caller})


app = Starlette(routes=[Route("/reports/summary", summary, methods=["GET"])])
health = Starlette(routes=rt.health_routes())


def main() -> None:
    rt.start()
    ctxs = rt.server_contexts()
    server.run([(app, 8443, ctxs.base), (health, 8080, None)], on_started=lambda: setattr(rt, "listening", True))


if __name__ == "__main__":
    main()
