"""GĐ6 — máy chủ đo hiệu năng cho k6. Cùng ngăn xếp với service thật (uvicorn + Starlette + trustkit, image service
ghim digest), nghiệp vụ rỗng (kiểm JSON rồi trả 200) để độ trễ chỉ khác nhau ở LỚP BẢO MẬT:

  cấu hình        cổng   kiểm tra                                                             danh tính của pod
  p0              :8080  HTTP thuần + IP nội bộ (10.42.0.0/16) + API key dùng chung (W1/W2 P0)  —
  mtls            :8443  mTLS SPIFFE (exact ID, TLS 1.3) — xác thực transport                   order-svc
  authz           :8443  mTLS + token Keycloak (RS256, JWKS cache, aud = order-svc) + OPA (P1) order-svc
  full            :8443  mTLS + token ủy quyền của sts (ES256, cnf = cert bên gọi, jti một lần)  payment-svc
                         + OPA (P4) — bên gọi phải đổi token ở sts trước mỗi request

Pod chạy `python /bench/server.py` (ConfigMap) với BENCH_AS = order-svc | payment-svc: cùng image, service account
và nhãn của service đó nên SPIRE cấp đúng SVID; readinessProbe luôn sai nên pod không lọt vào Service thật, k6 gọi
thẳng IP pod. Không điểm neo audit, Vault hay DB (không gọi rt.on_started): chỉ đo xác thực/phân quyền, nhưng VẪN
ghi sự kiện authn/token/authz/delegation có chuỗi băm như service thật.
"""
from __future__ import annotations

import hmac
import ipaddress
import json
import os
import sys
import time

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from trustkit import server
from trustkit.service import (InvalidToken, Runtime, Unauthenticated, forbidden_response, invalid_token_response,
                              unauthenticated_response)

NAME = os.environ.get("BENCH_AS", "order-svc")
rt = Runtime(NAME)
P0_KEY = os.environ.get("BENCH_P0_KEY", "")
CIDRS = [ipaddress.ip_network(c.strip()) for c in os.environ.get("TRUSTED_CIDRS", "10.42.0.0/16").split(",")]


async def _payload(request: Request) -> dict:
    data = json.loads(await request.body() or b"null")
    if not isinstance(data, dict) or not isinstance(data.get("amount"), int):
        raise ValueError("amount")
    return data


def _ok(cfg: str, data: dict, **kw) -> JSONResponse:
    return JSONResponse({"ok": True, "config": cfg, "amount": data["amount"], **kw})


async def p0(request: Request):
    ip = request.client.host if request.client else "0.0.0.0"
    if not any(ipaddress.ip_address(ip) in n for n in CIDRS):
        return JSONResponse({"detail": "caller IP not in trusted range"}, status_code=403)
    if not P0_KEY or not hmac.compare_digest(request.headers.get("x-api-key", ""), P0_KEY):
        return JSONResponse({"detail": "invalid API key"}, status_code=401)
    try:
        data = await _payload(request)
    except ValueError:
        return JSONResponse({"error": "bad_request"}, status_code=400)
    # P0 ghi một dòng JSON mỗi request (audit() của services/p0/app.py, không chuỗi băm)
    sys.stdout.write(json.dumps({"ts": time.time(), "service": "bench-p0", "baseline": "P0", "event": "allow",
                                 "caller_ip": ip}) + "\n")
    return _ok("p0", data, caller_ip=ip)


async def mtls(request: Request):
    try:
        auth = await rt.authenticate(request, require_signature=False, require_mtls=True, verify_signature=False)
        data = await _payload(request)
    except Unauthenticated as e:
        return unauthenticated_response(e)
    except ValueError:
        return JSONResponse({"error": "bad_request"}, status_code=400)
    return _ok("mtls", data, caller=auth.caller)


async def authz(request: Request):
    try:
        auth = await rt.authenticate(request, require_signature=False, require_mtls=True, verify_signature=False)
        user = await rt.user_token(request, auth)
    except Unauthenticated as e:
        return unauthenticated_response(e)
    except InvalidToken as e:
        return invalid_token_response(e)
    dec = await rt.authorize(request, auth, resource={"service": "order-svc", "type": "orders"}, action="create",
                             user=user)
    if not dec.allow:
        return forbidden_response(dec)
    try:
        data = await _payload(request)
    except ValueError:
        return JSONResponse({"error": "bad_request"}, status_code=400)
    return _ok("authz", data, caller=auth.caller, subject=user.username if user else None,
               policy_version=dec.policy_version)


async def full(request: Request):
    try:
        auth = await rt.authenticate(request, require_signature=False, require_mtls=True, verify_signature=False)
        dlg = await rt.delegation(request, auth)
    except Unauthenticated as e:
        return unauthenticated_response(e)
    except InvalidToken as e:
        return invalid_token_response(e)
    dec = await rt.authorize(request, auth, resource={"service": "payment-svc", "type": "payments"}, action="create",
                             delegation=dlg)
    if not dec.allow or dlg is None:
        return forbidden_response(dec)
    try:
        data = await _payload(request)
    except ValueError:
        return JSONResponse({"error": "bad_request"}, status_code=400)
    return _ok("full", data, caller=auth.caller, subject=dlg.username, actor=dlg.actor, jti=dlg.jti,
               policy_version=dec.policy_version)


def main() -> None:
    rt.start()
    routes = [Route("/bench/mtls", mtls, methods=["POST"]), Route("/bench/authz", authz, methods=["POST"]),
              Route("/bench/full", full, methods=["POST"]), *rt.health_routes()]
    plain = Starlette(routes=[Route("/bench/p0", p0, methods=["POST"]), *rt.health_routes()])
    server.run([(Starlette(routes=routes), 8443, rt.server_contexts().base), (plain, 8080, None)],
               on_started=lambda: setattr(rt, "listening", True))


if __name__ == "__main__":
    main()
