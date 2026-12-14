"""STS — OAuth 2.0 Token Exchange (RFC 8693) cho luồng ủy quyền người dùng → order-svc → payment-svc (Track F).

Yêu cầu (`POST /token`, application/x-www-form-urlencoded, trên listener mTLS của sts):
    grant_type          = urn:ietf:params:oauth:grant-type:token-exchange
    subject_token       = access token Keycloak của người dùng       subject_token_type = …:access_token
    actor_token         = JWT-SVID của bên gọi (aud = SPIFFE ID sts)  actor_token_type   = …:jwt
    audience            = SPIFFE ID của service đích (đúng MỘT)
    scope               = scope xin (bắt buộc, tách bằng dấu cách)

Kiểm theo thứ tự, lỗi nào trước từ chối trước (mã lỗi RFC 6749 §5.2 / RFC 8693 §2.2.2 + mã lý do ổn định):
  1. tham số (invalid_request / unsupported_grant_type);  2. actor_token = JWT-SVID hợp lệ, sub = peer mTLS
  (invalid_grant: actor_mismatch — JWT-SVID đánh cắp không dùng được từ pod khác);  3. subject_token =
  token Keycloak hợp lệ, aud chứa SPIFFE ID của actor (token được cấp cho chính actor), chưa từng ủy quyền
  (invalid_grant);  4. scope ⊆ scope của subject_token — xin rộng hơn là TỪ CHỐI, không âm thầm cắt
  (invalid_scope, AT-11);  5. PDP (OPA): cặp (actor, audience) trong bảng ủy quyền, scope ⊆ scope ủy quyền
  được (invalid_target / invalid_scope / unauthorized_client); OPA lỗi → từ chối (fail-closed).

Token phát ra (M9): JWS ES256 header {alg, typ: nt2205-delegation+jwt, kid = thumbprint RFC 7638 của
phiên bản khóa sts-signing}, claims {iss = SPIFFE ID sts, sub = sub người dùng, act = {sub: actor},
aud = audience, scope, tenant, iat, exp = iat + 120, jti 128 bit, cnf = {x5t#S256: chứng chỉ mTLS của actor}},
ký bằng Vault Transit (khóa không rời Vault). STS tự kiểm lại chữ ký bằng JWKS của mình trước khi trả.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import time
from dataclasses import dataclass
from typing import Awaitable, Callable

import jwt as pyjwt
from cryptography.hazmat.primitives import serialization

from . import jwtsvid
from .spiffeid import IdentityError
from .tokens import DELEGATION_TTL_S, DELEGATION_TYP, UserToken

GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
TT_ACCESS = "urn:ietf:params:oauth:token-type:access_token"
TT_JWT = "urn:ietf:params:oauth:token-type:jwt"
SINGLE = ("grant_type", "subject_token", "subject_token_type", "actor_token", "actor_token_type", "scope",
          "requested_token_type")


class ExchangeError(Exception):
    def __init__(self, status: int, error: str, reason: str, detail: str = "", decision=None):
        super().__init__(reason)
        self.status, self.error, self.reason, self.detail, self.decision = status, error, reason, detail, decision

    def body(self) -> dict:
        return {"error": self.error, "error_description": self.reason}


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def jwk_thumbprint(jwk: dict) -> str:
    """RFC 7638 cho khóa EC: SHA-256 của {"crv","kty","x","y"} theo thứ tự từ điển, không khoảng trắng."""
    canon = json.dumps({k: jwk[k] for k in ("crv", "kty", "x", "y")}, separators=(",", ":"), sort_keys=True)
    return b64url(hashlib.sha256(canon.encode()).digest())


def ec_public_jwk(pem: str) -> dict:
    pub = serialization.load_pem_public_key(pem.encode())
    jwk = json.loads(pyjwt.algorithms.ECAlgorithm.to_jwk(pub))
    out = {"kty": "EC", "crv": jwk["crv"], "x": jwk["x"], "y": jwk["y"]}
    out.update(kid=jwk_thumbprint(out), use="sig", alg="ES256")
    return out


class TransitSigner:
    """Khóa ký trong Vault Transit. JWKS = mọi phiên bản còn dùng được của khóa (để token ký bằng phiên bản
    cũ vẫn kiểm được tới hết TTL sau khi xoay khóa)."""

    def __init__(self, vault, key: str = "sts-signing", cache_s: float = 60):
        self.vault, self.key, self.cache_s = vault, key, cache_s
        self._info: tuple[float, dict] | None = None

    async def _keyinfo(self, refresh: bool = False) -> dict:
        now = time.time()
        if refresh or self._info is None or now - self._info[0] > self.cache_s:
            d = await self.vault.key_info(self.key)
            if d.get("type") != "ecdsa-p256" or d.get("exportable") or not d.get("supports_signing"):
                raise RuntimeError(f"khóa {self.key} sai cấu hình: type={d.get('type')} exportable={d.get('exportable')}")
            vers = {int(v): k for v, k in d["keys"].items()}
            self._info = (now, {"latest": int(d["latest_version"]), "min": int(d.get("min_available_version") or 0),
                                "jwk": {v: ec_public_jwk(k["public_key"]) for v, k in vers.items()}})
        return self._info[1]

    async def jwks(self) -> dict:
        info = await self._keyinfo()
        return {"keys": [dict(j, **{"x-vault-version": v}) for v, j in sorted(info["jwk"].items())]}

    async def current(self) -> tuple[str, int]:
        info = await self._keyinfo()
        v = info["latest"]
        return info["jwk"][v]["kid"], v

    async def sign(self, signing_input: bytes, version: int) -> str:
        got, sig = await self.vault.sign_jws(self.key, signing_input, version)
        if got != version:
            raise RuntimeError(f"Vault ký bằng phiên bản {got}, yêu cầu {version}")
        return sig

    async def public_key(self, kid: str):
        info = await self._keyinfo()
        for j in info["jwk"].values():
            if j["kid"] == kid:
                return pyjwt.PyJWK(j, algorithm="ES256").key
        return None


@dataclass
class Issued:
    token: str
    claims: dict
    kid: str
    key_version: int
    decision: object


class StsCore:
    def __init__(self, *, sts_id: str, trust_domain: str, jwt_issuer: str | None, source,
                 verify_user: Callable[..., Awaitable[UserToken]], authorize: Callable[..., Awaitable[object]],
                 signer: TransitSigner, name_of: Callable[[str], str | None], ttl: int = DELEGATION_TTL_S):
        self.sts_id, self.trust_domain, self.jwt_issuer = sts_id, trust_domain, jwt_issuer
        self.source, self.verify_user, self.authorize, self.signer = source, verify_user, authorize, signer
        self.name_of, self.ttl = name_of, ttl

    @staticmethod
    def _one(form: dict[str, list[str]], name: str, required: bool = True) -> str | None:
        vals = form.get(name) or []
        if len(vals) > 1:
            raise ExchangeError(400, "invalid_request", "parameter_repeated", name)
        if not vals or vals[0] == "":
            if required:
                raise ExchangeError(400, "invalid_request", f"{name}_missing")
            return None
        return vals[0]

    async def exchange(self, form: dict[str, list[str]], *, peer_id: str, peer_x5t: str, trace_id: str | None,
                       now: float | None = None, peer_serial: str | None = None) -> Issued:
        now = time.time() if now is None else now
        # 1. tham số
        gt = self._one(form, "grant_type")
        if gt != GRANT:
            raise ExchangeError(400, "unsupported_grant_type", "grant_type_not_token_exchange", str(gt)[:80])
        subject_token = self._one(form, "subject_token")
        if self._one(form, "subject_token_type") != TT_ACCESS:
            raise ExchangeError(400, "invalid_request", "subject_token_type_unsupported")
        actor_token = self._one(form, "actor_token", required=False)
        if actor_token is None:
            raise ExchangeError(400, "invalid_request", "actor_token_required",
                                "ủy quyền phải nêu actor (chỉ impersonation là không được phép)")
        if self._one(form, "actor_token_type") != TT_JWT:
            raise ExchangeError(400, "invalid_request", "actor_token_type_unsupported")
        rtt = self._one(form, "requested_token_type", required=False)
        if rtt not in (None, TT_ACCESS, TT_JWT):
            raise ExchangeError(400, "invalid_request", "requested_token_type_unsupported", rtt)
        if form.get("resource"):
            raise ExchangeError(400, "invalid_target", "resource_not_supported", "dùng audience = SPIFFE ID")
        auds = form.get("audience") or []
        if len(auds) != 1 or not auds[0]:
            raise ExchangeError(400, "invalid_target", "audience_not_single", f"{len(auds)} audience")
        audience = auds[0]
        scope_raw = self._one(form, "scope", required=False)
        if scope_raw is None:
            raise ExchangeError(400, "invalid_scope", "scope_required", "phải xin scope tường minh")
        req_scopes = tuple(sorted(set(scope_raw.split())))
        # 2. actor = JWT-SVID của chính peer mTLS
        try:
            actor = jwtsvid.validate(actor_token, audience=self.sts_id, trust_domain=self.trust_domain,
                                     authorities=self.source.jwt_authorities, issuer=self.jwt_issuer, now=now)
        except IdentityError as e:
            raise ExchangeError(400, "invalid_grant", f"actor_{e.code}", e.detail) from None
        if str(actor.sub) != peer_id:
            raise ExchangeError(400, "invalid_grant", "actor_mismatch",
                                f"actor_token sub={actor.sub} mTLS peer={peer_id}")
        # 3. subject = token người dùng cấp cho chính actor
        try:
            user = await self.verify_user(subject_token, audience=peer_id, now=now)
        except IdentityError as e:
            raise ExchangeError(400, "invalid_grant", e.code.replace("user_token", "subject_token"), e.detail) from None
        if not user.tenant:
            raise ExchangeError(400, "invalid_grant", "subject_token_tenant_missing")
        # 4. không khuếch đại quyền so với token gốc
        extra = [s for s in req_scopes if s not in user.scopes]
        if extra:
            raise ExchangeError(400, "invalid_scope", "scope_exceeds_subject",
                                f"xin {list(req_scopes)}, token gốc có {list(user.scopes)}, thừa {extra}")
        # 5. PDP: bảng ủy quyền (actor, audience) → scope tối đa
        dec = await self.authorize(
            caller=peer_id, subject=user.sub, actor=None, tenant=user.tenant,
            resource={"service": "sts", "type": "token", "id": None, "owner_tenant": None}, action="exchange",
            token_ctx={"kind": "user", "verified": True, "scopes": list(user.scopes)},
            exchange={"audience": audience, "scopes": list(req_scopes), "subject_scopes": list(user.scopes)},
            trace_id=trace_id, authn="mtls", caller_serial=peer_serial,
            extra={"subject_username": user.username, "audience": audience,
                                      "requested_scopes": list(req_scopes)})
        if not dec.allow:
            err = ("invalid_target" if dec.reason in ("exchange_target_not_allowed", "exchange_audience_invalid")
                   else "invalid_scope" if dec.reason.startswith("exchange_scope")
                   else "temporarily_unavailable" if dec.pdp_failure else "unauthorized_client")
            raise ExchangeError(503 if dec.pdp_failure else 400 if err != "unauthorized_client" else 403,
                                err, dec.reason, dec.detail, decision=dec)
        granted = tuple(dec.granted_scopes)
        if not granted or set(granted) != set(req_scopes):
            raise ExchangeError(400, "invalid_scope", "pdp_scope_mismatch", f"granted={granted}")
        # 6. phát token
        kid, version = await self.signer.current()
        iat = int(now)
        claims = {"iss": self.sts_id, "sub": user.sub, "aud": audience, "act": {"sub": peer_id},
                  "scope": " ".join(granted), "tenant": user.tenant, "iat": iat, "nbf": iat, "exp": iat + self.ttl,
                  "jti": b64url(os.urandom(16)), "cnf": {"x5t#S256": peer_x5t}}
        if user.username:
            claims["preferred_username"] = user.username
        header = {"alg": "ES256", "typ": DELEGATION_TYP, "kid": kid}
        si = (b64url(json.dumps(header, separators=(",", ":")).encode()) + "." +
              b64url(json.dumps(claims, separators=(",", ":"), ensure_ascii=False).encode()))
        sig = await self.signer.sign(si.encode(), version)
        token = si + "." + sig
        key = await self.signer.public_key(kid)  # tự kiểm: chữ ký Vault đúng khóa công bố trong JWKS
        pyjwt.decode(token, key, algorithms=["ES256"], options={"verify_aud": False, "verify_exp": False})
        return Issued(token, claims, kid, version, dec)
