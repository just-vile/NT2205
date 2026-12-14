"""Khung chung cho order/payment/report-svc và gateway (Starlette/FastAPI).

  * đọc registry, lấy SVID qua Workload API, KHÔNG mở cổng trước khi có SVID (AT-05) và thoát nếu SVID
    nhận được không phải SPIFFE ID của chính service trong registry (fail-closed);
  * cổng 8080 (HTTP): /healthz, /svid, /chain.pem, /bundle.pem (chỉ dữ liệu công khai) — dùng cho probe
    của Kubernetes/Knative và scripts/gd2.sh; payment-svc còn nhận request nghiệp vụ đã ký ở đây (Knative);
  * cổng 8443 (mTLS): listener với ServerContexts (allowed_callers của service, exact ID);
  * `authenticate()`: quyết định xác thực cho một request + sự kiện `authn` (D3);
  * GĐ4: `authorize()` — PEP hỏi OPA, sự kiện `authz` (D4); `user_token()` — token Keycloak của người dùng;
    `delegation()` — token ủy quyền của STS (D5), JWKS của sts lấy qua mTLS (exact ID sts).
  * GĐ5: audit chuỗi băm bật ngay khi có SVID đúng (events.enable_audit); `vault` — client Vault đăng nhập
    bằng JWT-SVID với role = tên service; `db` — PostgreSQL credential động (nếu registry khai báo role DB);
    `on_started()` khởi động điểm neo audit (Ed25519, Transit audit-anchor-<service>) và làm nóng Vault/DB;
    `on_shutdown()` neo lần cuối, đóng DB, thu hồi token Vault (lease DB bị thu hồi theo).
"""
from __future__ import annotations

import asyncio
import os
import sys
import time
from dataclasses import dataclass

from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse

import httpx

from . import events, httpsig, tokens
from .pep import PDP, Decision
from .registry import Registry
from .servers import ServerTLS
from .source import WorkloadAPISource
from .spiffeid import IdentityError
from .tls import ClientContexts, ServerContexts

MTLS_PORT = int(os.environ.get("MTLS_PORT", "8443"))
HTTP_PORT = int(os.environ.get("HTTP_PORT", "8080"))


@dataclass(frozen=True)
class Auth:
    caller: str
    method: str          # mtls | httpsig | mtls+httpsig
    transport_peer: str | None
    svid_serial: str | None
    signature: httpsig.Caller | None
    transport_x5t: str | None = None

    @property
    def presenter_x5t(self) -> str | None:
        """Chứng chỉ bên gọi dùng ở request này: peer mTLS nếu có (gắn kênh), nếu không thì chứng chỉ đã ký
        request RFC 9421. So với cnf.x5t#S256 của token ủy quyền."""
        return self.transport_x5t or (self.signature.x5t if self.signature else None)

    @property
    def caller_serial(self) -> str | None:
        return self.svid_serial or (self.signature.serial if self.signature else None)


class Unauthenticated(Exception):
    def __init__(self, reason: str, detail: str = ""):
        super().__init__(reason)
        self.reason, self.detail = reason, detail


class InvalidToken(Exception):
    """Token Bearer (người dùng / ủy quyền) không hợp lệ → 401 invalid_token (RFC 6750)."""

    def __init__(self, reason: str, detail: str = ""):
        super().__init__(reason)
        self.reason, self.detail = reason, detail


def bearer(request: Request) -> str | None:
    h = request.headers.get("authorization")
    if not h:
        return None
    scheme, _, tok = h.partition(" ")
    if scheme.lower() != "bearer" or not tok.strip():
        raise InvalidToken("authorization_scheme", "cần Authorization: Bearer <token>")
    return tok.strip()


def trace_id(request: Request) -> str | None:
    tp = request.headers.get("traceparent", "")
    parts = tp.split("-")
    return parts[1] if len(parts) == 4 and len(parts[1]) == 32 else None


class Runtime:
    def __init__(self, name: str, registry: Registry | None = None, source=None):
        self.name = name
        self.registry = registry or Registry.load()
        self.me = self.registry.services[name]
        self.source = source or WorkloadAPISource()
        self.listening = False
        self.contexts = ClientContexts(self.source)
        self._verifier: httpsig.Verifier | None = None
        self.server_tls = ServerTLS(self.source)
        p = self.registry.pdp
        self.pdp = PDP(p["url"], tls=self.server_tls, timeout=float(p.get("timeout_s", 1.0))) if p.get("url") else None
        kc = self.registry.keycloak
        self.user_jwks = tokens.JwksCache(self._fetch_keycloak_jwks) if kc.get("jwks_uri") else None
        self.sts_jwks = tokens.JwksCache(self._fetch_sts_jwks, ttl=60) if "sts" in self.registry.services else None
        self.jti_cache = tokens.JtiCache()
        self._sts_caller = None
        self._vault = None
        self._db = None
        self.anchorer = None
        self._bg: list = []

    # ---- khởi động
    def start(self, timeout: float | None = None) -> None:
        self.source.start()
        svid = self.source.wait(timeout)
        if str(svid.spiffe_id) != self.me.spiffe_id:
            events.emit("identity_mismatch", got=str(svid.spiffe_id), expected=self.me.spiffe_id)
            sys.exit(3)
        if self.registry.audit.get("enabled", True):
            events.enable_audit(self.me.spiffe_id, lambda: self.source.current().serial)
        events.emit("identity_ok", spiffe_id=self.me.spiffe_id, serial=svid.serial,
                    registry_version=self.registry.version,
                    audit_boot_id=events.CHAIN.boot_id if events.CHAIN else None)

    # ---- GĐ5: Vault (JWT-SVID), DB động, điểm neo audit
    @property
    def vault(self):
        if self._vault is None:
            from .vault import VaultClient
            v = self.registry.vault
            if not v.get("addr"):
                raise RuntimeError("registry: thiếu vault.addr")
            self._vault = VaultClient(v["addr"], self.source, role=self.registry.vault_role(self.name),
                                      auth_path=v.get("jwt_auth_path", "jwt"), audience=v.get("audience", "vault"),
                                      tls=self.server_tls)
        return self._vault

    @property
    def db(self):
        if self._db is None:
            from .db import DynamicDB
            d = self.registry.database
            role = (d.get("roles") or {}).get(self.name)
            if not role:
                raise RuntimeError(f"registry: {self.name} không có role DB")
            self._db = DynamicDB(self.vault, self.source, role=role, host=d["host"], port=int(d.get("port", 5432)),
                                 dbname=d.get("dbname", "shop"), sslmode=d.get("sslmode", "verify-full"),
                                 app=self.name)
        return self._db

    def has_db(self) -> bool:
        return bool((self.registry.database.get("roles") or {}).get(self.name))

    def on_started(self) -> None:
        """Gọi trong event loop khi mọi listener đã bind."""
        self.listening = True
        a = self.registry.audit
        if events.CHAIN is not None and self.registry.vault.get("addr") and a.get("anchor", True):
            from .anchor import Anchorer
            self.anchorer = Anchorer(self.vault.sign_ed25519, f"{a.get('anchor_key_prefix', 'audit-anchor-')}{self.name}",
                                     every=int(a.get("anchor_every", 100)),
                                     interval_s=float(a.get("anchor_interval_s", 60)))
            self.anchorer.start()
        self._bg.append(asyncio.get_running_loop().create_task(self._warmup()))

    async def _warmup(self) -> None:
        """Đăng nhập Vault + xin credential DB sớm (lỗi chỉ ghi log; request đầu tiên sẽ thử lại)."""
        try:
            if self.registry.vault.get("addr") and (self.anchorer or self.has_db()):
                await self.vault.token()
            if self.has_db():
                await self.db.run(lambda c: c.execute("select 1"))
        except Exception as e:  # noqa: BLE001
            events.emit("warmup_error", error=type(e).__name__, detail=str(e)[:200])

    async def on_shutdown(self) -> None:
        events.emit("shutdown", reason="signal")
        if self.anchorer is not None:
            await self.anchorer.stop()
        if self._db is not None:
            await self._db.close()
        if self._vault is not None:
            await self._vault.revoke_self()

    def server_contexts(self) -> ServerContexts:
        return ServerContexts(self.source, self.registry.callers_policy(self.name))

    @property
    def verifier(self) -> httpsig.Verifier:
        if self._verifier is None:
            self._verifier = httpsig.Verifier(
                self_id=self.me.spiffe_id, logical_base=self.me.logical_uri,
                policy=self.registry.callers_policy(self.name), source=self.source,
                jwt_issuer=self.registry.jwt_issuer)
        return self._verifier

    # ---- xác thực một request
    async def authenticate(self, request: Request, *, require_signature: bool, require_mtls: bool = False,
                           verify_signature: bool = True) -> Auth:
        """require_signature: chữ ký RFC 9421 bắt buộc (đường qua proxy). verify_signature=False: service chỉ
        xác thực transport và để chữ ký đi qua nguyên vẹn (gateway — chữ ký dành cho bên nhận cuối)."""
        peer = getattr(request.state, "spiffe_peer", None)
        tid = trace_id(request)
        base = dict(path=request.url.path, method=request.method, trace_id=tid,
                    transport_peer=peer.spiffe_id if peer else None,
                    transport_serial=peer.serial if peer else None,
                    listener="mtls" if getattr(request.state, "tls", False) else "http")
        try:
            if require_mtls and peer is None:
                raise Unauthenticated("mtls_required", "business endpoint only on the mTLS listener")
            sig = None
            has_sig = "signature" in request.headers or "signature-input" in request.headers
            if require_signature or peer is None or (verify_signature and has_sig):
                body = await request.body()
                raw = request.scope.get("raw_path") or request.url.path.encode()
                qs = request.scope.get("query_string") or b""
                path_qs = raw.decode("latin-1") + ("?" + qs.decode("latin-1") if qs else "")
                headers = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in request.headers.raw]
                try:
                    sig = self.verifier.verify(request.method, path_qs, headers, body)
                except IdentityError as e:
                    raise Unauthenticated(e.code, e.detail) from None
                if peer is not None and peer.spiffe_id != sig.spiffe_id:
                    raise Unauthenticated("signer_transport_mismatch",
                                          f"signer={sig.spiffe_id} transport={peer.spiffe_id}")
            caller = sig.spiffe_id if sig else peer.spiffe_id
            method = "mtls+httpsig" if (sig and peer) else "httpsig" if sig else "mtls"
            auth = Auth(caller, method, peer.spiffe_id if peer else None, peer.serial if peer else None, sig,
                        peer.x5t if peer else None)
            events.emit("authn", layer="request", role="server", decision="allow", reason="ok", caller=caller,
                        authn=method, signer_serial=sig.serial if sig else None,
                        signature_created=sig.created if sig else None, **base)
            return auth
        except Unauthenticated as e:
            events.emit("authn", layer="httpsig" if e.reason != "mtls_required" else "transport", role="server",
                        decision="deny", reason=e.reason, detail=e.detail[:200], **base)
            raise

    # ---- GĐ4: phân quyền (PEP → OPA)
    async def decide(self, *, caller: str | None, resource: dict, action: str, subject: str | None = None,
                     actor: str | None = None, tenant: str | None = None, token_ctx: dict | None = None,
                     exchange: dict | None = None, trace_id: str | None = None, authn: str | None = None,
                     caller_serial: str | None = None, extra: dict | None = None) -> Decision:
        """Hỏi PDP và ghi sự kiện `authz` (D4). Không có PDP cấu hình → từ chối (fail-closed)."""
        inp = {"caller_spiffe_id": caller, "subject": subject, "actor": actor, "resource": resource,
               "action": action, "tenant": tenant,
               "context": {"authn": authn, "trace_id": trace_id, "service": self.name,
                           "token": token_ctx or {"kind": "none", "verified": False, "scopes": []},
                           **({"exchange": exchange} if exchange is not None else {})}}
        if self.pdp is None:
            dec = Decision(False, "pdp_not_configured", None)
        else:
            dec = await self.pdp.decide(inp)
        events.emit("authz", decision="allow" if dec.allow else "deny", reason=dec.reason,
                    policy_version=dec.policy_version, rule=dec.rule, pdp_ms=dec.ms, detail=dec.detail or None,
                    caller=caller, caller_serial=caller_serial, authn=authn, subject=subject, actor=actor,
                    tenant=tenant, resource=resource, action=action,
                    token_kind=(token_ctx or {}).get("kind", "none"), scopes=(token_ctx or {}).get("scopes"),
                    granted_scopes=list(dec.granted_scopes) or None, trace_id=trace_id, **(extra or {}))
        return dec

    async def authorize(self, request: Request, auth: Auth, *, resource: dict, action: str,
                        user: tokens.UserToken | None = None, delegation: tokens.Delegation | None = None,
                        extra: dict | None = None) -> Decision:
        if delegation is not None:
            subject, actor, tenant = delegation.sub, delegation.actor, delegation.tenant
            tctx = {"kind": "delegation", "verified": True, "scopes": list(delegation.scopes)}
            extra = {"jti": delegation.jti, "delegation_kid": delegation.kid,
                     "subject_username": delegation.username, **(extra or {})}
        elif user is not None:
            subject, actor, tenant = user.sub, None, user.tenant
            tctx = {"kind": "user", "verified": True, "scopes": list(user.scopes)}
            extra = {"subject_username": user.username, "user_azp": user.azp, **(extra or {})}
        else:
            subject = actor = tenant = None
            tctx = None
        return await self.decide(caller=auth.caller, resource=resource, action=action, subject=subject,
                                 actor=actor, tenant=tenant, token_ctx=tctx, trace_id=trace_id(request),
                                 authn=auth.method, caller_serial=auth.caller_serial,
                                 extra={"path": request.url.path, "method": request.method, **(extra or {})})

    # ---- GĐ4: token Bearer
    async def _fetch_keycloak_jwks(self) -> dict:
        async with httpx.AsyncClient(verify=self.server_tls.context(), trust_env=False, timeout=5) as c:
            r = await c.get(self.registry.keycloak["jwks_uri"])
            r.raise_for_status()
            return r.json()

    async def _fetch_sts_jwks(self) -> dict:
        from .client import Caller, Route as Dest
        sts = self.registry.services["sts"]
        if self._sts_caller is None:
            self._sts_caller = Caller(self.source, self.contexts)
        r = await self._sts_caller.request(Dest("sts-jwks", f"https://{sts.endpoint}", sts.spiffe_id,
                                                sts.logical_uri, sts.spiffe_id), "GET", "/jwks", sign=False)
        r.raise_for_status()
        return r.json()

    async def verify_user(self, token: str, *, audience: str | None = None, now: float | None = None):
        kc = self.registry.keycloak
        if self.user_jwks is None:
            raise IdentityError("user_token_not_configured")
        return await tokens.verify_user_token(token, jwks=self.user_jwks, issuer=kc["issuer"],
                                              audience=audience or self.me.spiffe_id,
                                              clients=kc.get("clients", []), now=now)

    async def user_token(self, request: Request, auth: Auth) -> tokens.UserToken | None:
        """Authorization: Bearer <token Keycloak> (aud chứa SPIFFE ID của service này). Không có → None."""
        tok = bearer(request)
        if tok is None:
            return None
        try:
            u = await self.verify_user(tok)
        except IdentityError as e:
            events.emit("token", kind="user", decision="deny", reason=e.code, detail=e.detail[:200],
                        caller=auth.caller, path=request.url.path, trace_id=trace_id(request))
            raise InvalidToken(e.code, e.detail) from None
        events.emit("token", kind="user", decision="allow", reason="ok", caller=auth.caller, subject=u.sub,
                    subject_username=u.username, tenant=u.tenant, scopes=list(u.scopes), azp=u.azp,
                    token_exp=u.exp, path=request.url.path, trace_id=trace_id(request))
        return u

    async def delegation(self, request: Request, auth: Auth) -> tokens.Delegation | None:
        """Authorization: Bearer <token ủy quyền của STS>. Không có → None (PDP sẽ từ chối token_required)."""
        tok = bearer(request)
        if tok is None:
            return None
        if self.sts_jwks is None:
            raise InvalidToken("delegation_not_configured")
        try:
            d = await tokens.verify_delegation(tok, jwks=self.sts_jwks, sts_id=self.registry.id("sts"),
                                               self_id=self.me.spiffe_id, caller_id=auth.caller,
                                               presenter_x5t=auth.presenter_x5t, jti_cache=self.jti_cache)
        except IdentityError as e:
            events.emit("delegation", step="verify", decision="deny", reason=e.code, detail=e.detail[:240],
                        caller=auth.caller, caller_serial=auth.caller_serial, authn=auth.method,
                        presenter_x5t=auth.presenter_x5t, path=request.url.path, trace_id=trace_id(request))
            raise InvalidToken(e.code, e.detail) from None
        events.emit("delegation", step="verify", decision="allow", reason="ok", caller=auth.caller,
                    caller_serial=auth.caller_serial, authn=auth.method, subject=d.sub,
                    subject_username=d.username, actor=d.actor, audience=d.audience, scopes=list(d.scopes),
                    tenant=d.tenant, jti=d.jti, kid=d.kid, cnf_x5t=d.cnf_x5t, token_iat=d.iat, token_exp=d.exp,
                    ttl_s=d.exp - d.iat, path=request.url.path, trace_id=trace_id(request))
        return d

    # ---- endpoint công khai trên cổng HTTP
    def health_routes(self):
        from starlette.routing import Route

        async def healthz(request):
            ok = self.source.ready and self.listening
            return JSONResponse({"ready": ok}, status_code=200 if ok else 503)

        async def svid(request):
            s = self.source.current()
            d = s.describe()
            return JSONResponse({"service": self.name, **events.META, **d, "expected_spiffe_id": self.me.spiffe_id,
                                 "id_match": d["spiffe_id"] == self.me.spiffe_id,
                                 "rotations": getattr(self.source, "rotations", 0), "generation": s.generation})

        async def chain(request):
            return PlainTextResponse(self.source.current().chain_pem, media_type="application/x-pem-file")

        async def bundle(request):
            return PlainTextResponse(self.source.current().bundle_pem, media_type="application/x-pem-file")

        return [Route("/healthz", healthz), Route("/svid", svid), Route("/chain.pem", chain),
                Route("/bundle.pem", bundle)]


def unauthenticated_response(e: Unauthenticated) -> JSONResponse:
    return JSONResponse({"error": "unauthenticated", "reason": e.reason}, status_code=401)


def invalid_token_response(e: InvalidToken) -> JSONResponse:
    return JSONResponse({"error": "invalid_token", "reason": e.reason}, status_code=401,
                        headers={"www-authenticate": f'Bearer error="invalid_token", error_description="{e.reason}"'})


def forbidden_response(d: Decision) -> JSONResponse:
    """Từ chối của PEP (kể cả khi PDP lỗi — fail-closed): 403, kèm lý do và policy_version."""
    return JSONResponse({"error": "forbidden", "reason": d.reason, "policy_version": d.policy_version,
                         "rule": d.rule}, status_code=403)


def now_iso() -> str:
    return events.iso(time.time())
