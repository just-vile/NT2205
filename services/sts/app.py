"""sts (GĐ4, Track F) — Security Token Service theo RFC 8693, chạy ở ns security (wk-02).

  :8443 mTLS (trustkit, exact ID; mọi workload đã đăng ký được XÁC THỰC, OPA quyết định ai được làm gì)
     POST /token   đổi token: subject_token (Keycloak) + actor_token (JWT-SVID) → token ủy quyền 2 phút
                   (logic: trustkit/sts.py; PEP: resource sts/token, action exchange — chỉ order-svc)
     GET  /jwks    khóa công khai của sts-signing (mọi phiên bản còn dùng) — PEP: sts/jwks read
  :8080 HTTP: /healthz, /svid… (chỉ dữ liệu công khai)

Khóa ký nằm trong Vault Transit (`sts-signing`, ECDSA P-256, không export). sts đăng nhập Vault bằng
JWT-SVID (aud = vault, role sts) — không có secret tĩnh nào trong pod. Không bao giờ ghi token ra log:
sự kiện `delegation` chỉ có claims đã phát (jti, sub, act, aud, scope, exp, cnf).
"""
from __future__ import annotations

import time
from urllib.parse import parse_qs

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from trustkit import events, server
from trustkit.service import (Runtime, Unauthenticated, forbidden_response, trace_id,
                              unauthenticated_response)
from trustkit.sts import ExchangeError, StsCore, TransitSigner

rt = Runtime("sts")
reg = rt.registry
vault = rt.vault   # role sts (bound_subject = SPIFFE ID sts); GĐ5: cùng token ký điểm neo audit-anchor-sts
signer = TransitSigner(vault, key=reg.sts.get("signing_key", "sts-signing"))
core = StsCore(sts_id=rt.me.spiffe_id, trust_domain=reg.trust_domain, jwt_issuer=reg.jwt_issuer, source=rt.source,
               verify_user=rt.verify_user, authorize=rt.decide, signer=signer, name_of=reg.name_of,
               ttl=int(reg.sts.get("token_ttl_s", 120)))
NO_STORE = {"cache-control": "no-store", "pragma": "no-cache"}


async def token(request: Request):
    t0 = time.perf_counter()
    try:
        auth = await rt.authenticate(request, require_signature=False, require_mtls=True, verify_signature=False)
    except Unauthenticated as e:
        return unauthenticated_response(e)
    tid = trace_id(request)
    base = dict(step="exchange", caller=auth.caller, caller_serial=auth.caller_serial, trace_id=tid)
    if request.headers.get("content-type", "").split(";")[0].strip() != "application/x-www-form-urlencoded":
        events.emit("delegation", decision="deny", reason="content_type", **base)
        return JSONResponse({"error": "invalid_request", "error_description": "content_type"}, 400, NO_STORE)
    body = await request.body()
    if len(body) > 32 * 1024:
        return JSONResponse({"error": "invalid_request", "error_description": "too_large"}, 400, NO_STORE)
    form = parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
    try:
        issued = await core.exchange(form, peer_id=auth.caller, peer_x5t=auth.presenter_x5t, trace_id=tid,
                                     peer_serial=auth.caller_serial)
    except ExchangeError as e:
        events.emit("delegation", decision="deny", reason=e.reason, error=e.error, detail=e.detail[:240],
                    audience=(form.get("audience") or [None])[0], requested_scope=(form.get("scope") or [None])[0],
                    policy_version=getattr(e.decision, "policy_version", None),
                    ms=round((time.perf_counter() - t0) * 1000, 1), **base)
        if e.decision is not None and e.status == 403:
            return forbidden_response(e.decision)
        return JSONResponse(e.body(), e.status, NO_STORE)
    except Exception as e:  # Vault/OPA/Keycloak lỗi → không phát token (fail-closed)
        events.emit("delegation", decision="deny", reason="sts_internal_error",
                    detail=f"{type(e).__name__}: {e}"[:240], **base)
        return JSONResponse({"error": "temporarily_unavailable", "error_description": "sts_internal_error"},
                            503, NO_STORE)
    c = issued.claims
    events.emit("delegation", decision="allow", reason="ok", subject=c["sub"],
                subject_username=c.get("preferred_username"), actor=c["act"]["sub"], audience=c["aud"],
                requested_scope=(form.get("scope") or [None])[0], granted_scope=c["scope"], tenant=c["tenant"],
                jti=c["jti"], token_iat=c["iat"], token_exp=c["exp"], ttl_s=c["exp"] - c["iat"],
                cnf_x5t=c["cnf"]["x5t#S256"], kid=issued.kid, key_name=signer.key, key_version=issued.key_version,
                policy_version=issued.decision.policy_version, rule=issued.decision.rule,
                ms=round((time.perf_counter() - t0) * 1000, 1), **base)
    return JSONResponse({"access_token": issued.token,
                         "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
                         "token_type": "Bearer", "expires_in": c["exp"] - c["iat"], "scope": c["scope"]},
                        200, NO_STORE)


async def jwks(request: Request):
    try:
        auth = await rt.authenticate(request, require_signature=False, require_mtls=True, verify_signature=False)
    except Unauthenticated as e:
        return unauthenticated_response(e)
    dec = await rt.authorize(request, auth, resource={"service": "sts", "type": "jwks"}, action="read")
    if not dec.allow:
        return forbidden_response(dec)
    try:
        return JSONResponse(await signer.jwks(), headers={"cache-control": "max-age=60"})
    except Exception as e:
        events.emit("jwks_error", error=f"{type(e).__name__}: {e}"[:240])
        return JSONResponse({"error": "temporarily_unavailable"}, 503)


app = Starlette(routes=[Route("/token", token, methods=["POST"]), Route("/jwks", jwks, methods=["GET"])])
health = Starlette(routes=rt.health_routes())


def main() -> None:
    rt.start()
    ctxs = rt.server_contexts()
    server.run([(app, 8443, ctxs.base), (health, 8080, None)], on_started=rt.on_started, on_shutdown=rt.on_shutdown)


if __name__ == "__main__":
    main()
