"""Token người dùng (Keycloak, M10) và token ủy quyền (STS, M9) — xác minh theo 07-crypto-design §3.2, §3.4.

Quy tắc chung (CR-05): chỉ ES256; khóa theo `kid` từ JWKS tin cậy cấu hình sẵn (Keycloak realm / STS qua
mTLS), không bao giờ lấy khóa từ header `jwk`/`jku`/`x5u`/`x5c`; `iss` khớp chính xác; `exp`/`iat` bắt buộc,
lệch đồng hồ ±30 s.

Token người dùng (subject_token ở STS, Authorization ở order-svc/report-svc):
  typ (claim) = "Bearer" (access token, không nhận ID/refresh token); `aud` chứa SPIFFE ID của bên nhận;
  `azp` thuộc client cho phép; không có `act` (chưa từng được ủy quyền).

Token ủy quyền (Authorization ở payment-svc), CR-08:
  header typ = "nt2205-delegation+jwt" (kiểu tường minh, RFC 8725 §3.11 — token Keycloak hay JWT-SVID
  không thể bị hiểu nhầm là token ủy quyền); iss = SPIFFE ID của sts; aud là MỘT giá trị = chính mình;
  exp − iat ≤ 120 s; `act.sub` = bên gọi đã xác thực, không có act lồng; `cnf.x5t#S256` = thumbprint
  chứng chỉ mà bên gọi dùng ở request này (peer mTLS hoặc Workload-Certificate của chữ ký RFC 9421);
  `jti` chưa dùng (một lần, cache tới exp).
"""
from __future__ import annotations

import asyncio
import hmac
import json
import threading
import time
from dataclasses import dataclass, field
from typing import Awaitable, Callable

import jwt as pyjwt

from .spiffeid import IdentityError

ALG = "ES256"
LEEWAY_S = 30            # token người dùng (Keycloak: đồng hồ ngoài cụm)
DELEGATION_LEEWAY_S = 5  # token ủy quyền: sts và bên kiểm cùng cụm (NTP); 30 s sẽ kéo TTL 2 phút thành 2,5 phút
DELEGATION_TYP = "nt2205-delegation+jwt"
DELEGATION_TTL_S = 120
USER_MAX_TTL_S = 3600


def _b64json(seg: str) -> dict:
    import base64
    try:
        return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
    except Exception:
        return {}


def unverified_summary(token: str) -> dict:
    """Tóm tắt KHÔNG đáng tin (chưa kiểm chữ ký) để ghi lý do chẩn đoán. Không dùng để quyết định."""
    parts = token.split(".") if isinstance(token, str) else []
    if len(parts) != 3:
        return {"shape": f"{len(parts)} segments"}
    h, c = _b64json(parts[0]), _b64json(parts[1])
    act = c.get("act")
    return {"typ": h.get("typ"), "alg": h.get("alg"), "iss": c.get("iss"), "aud": c.get("aud"),
            "act": (act.get("sub") if isinstance(act, dict) else None) or ("absent" if act is None else "malformed"),
            "azp": c.get("azp")}


class JwksCache:
    """kid → khóa công khai EC P-256 từ một JWKS tin cậy. Làm mới sau `ttl`; kid lạ → làm mới (tối đa mỗi
    `min_refresh_s` giây một lần, chống bị ép gọi liên tục)."""

    def __init__(self, fetch: Callable[[], Awaitable[dict]], *, ttl: float = 300, min_refresh_s: float = 10):
        self.fetch, self.ttl, self.min_refresh_s = fetch, ttl, min_refresh_s
        self._keys: dict[str, object] = {}
        self._at = 0.0
        self._lock = asyncio.Lock()

    @staticmethod
    def parse(jwks: dict) -> dict:
        out = {}
        for k in (jwks or {}).get("keys", []):
            if k.get("kty") != "EC" or k.get("crv") != "P-256" or k.get("use", "sig") != "sig":
                continue
            if k.get("alg", ALG) != ALG or not k.get("kid"):
                continue
            out[k["kid"]] = pyjwt.PyJWK(k, algorithm=ALG).key
        return out

    async def refresh(self) -> None:
        async with self._lock:
            self._keys = self.parse(await self.fetch())
            self._at = time.time()

    async def key(self, kid: str):
        now = time.time()
        if now - self._at > self.ttl:
            await self.refresh()
        k = self._keys.get(kid)
        if k is None and now - self._at > self.min_refresh_s:
            await self.refresh()
            k = self._keys.get(kid)
        return k

    @property
    def kids(self) -> list[str]:
        return sorted(self._keys)


class JtiCache:
    """jti đã dùng, giữ tới exp + leeway. Đầy → từ chối (fail-closed)."""

    def __init__(self, max_entries: int = 200_000):
        self.max = max_entries
        self._d: dict[str, float] = {}
        self._lock = threading.Lock()

    def seen_or_add(self, jti: str, exp: float, now: float) -> bool:
        with self._lock:
            if len(self._d) >= self.max // 2:
                self._d = {k: v for k, v in self._d.items() if v > now}
            hit = self._d.get(jti)
            if hit is not None and hit > now:
                return True
            if len(self._d) >= self.max:
                raise IdentityError("delegation_jti_cache_full")
            self._d[jti] = exp + LEEWAY_S
            return False


async def _key(jwks: JwksCache, kid: str, prefix: str):
    try:
        return await jwks.key(kid)
    except Exception as e:  # noqa: BLE001 — không tải được JWKS → từ chối
        raise IdentityError(f"{prefix}_jwks_unavailable", f"{type(e).__name__}: {e}"[:160]) from None


def _header(token: str, prefix: str) -> dict:
    if not isinstance(token, str) or token.count(".") != 2:
        raise IdentityError(f"{prefix}_malformed", "not a compact JWS")
    try:
        return pyjwt.get_unverified_header(token)
    except pyjwt.PyJWTError as e:
        raise IdentityError(f"{prefix}_malformed", str(e)[:120]) from None


def _decode(token: str, key, prefix: str, required: list[str]) -> dict:
    try:
        return pyjwt.decode(token, key, algorithms=[ALG],
                            options={"require": required, "verify_aud": False, "verify_exp": False,
                                     "verify_iat": False, "verify_nbf": False, "verify_iss": False})
    except pyjwt.InvalidSignatureError:
        raise IdentityError(f"{prefix}_signature_invalid") from None
    except pyjwt.MissingRequiredClaimError as e:
        raise IdentityError(f"{prefix}_claim_missing", str(e)) from None
    except pyjwt.PyJWTError as e:
        raise IdentityError(f"{prefix}_invalid", str(e)[:160]) from None


def _times(c: dict, prefix: str, now: float, max_ttl: float, leeway: float = LEEWAY_S) -> None:
    exp, iat = c.get("exp"), c.get("iat")
    if not isinstance(exp, (int, float)) or not isinstance(iat, (int, float)):
        raise IdentityError(f"{prefix}_invalid", "exp/iat not numeric")
    if now >= exp + leeway:
        raise IdentityError(f"{prefix}_expired", f"exp={int(exp)} now={int(now)}")
    if iat > now + leeway:
        raise IdentityError(f"{prefix}_iat_future", f"iat={int(iat)} now={int(now)}")
    if "nbf" in c and isinstance(c["nbf"], (int, float)) and c["nbf"] > now + leeway:
        raise IdentityError(f"{prefix}_not_yet_valid")
    if exp - iat > max_ttl + 5:
        raise IdentityError(f"{prefix}_ttl_too_long", f"ttl={int(exp - iat)}s")


def _scopes(c: dict) -> tuple:
    s = c.get("scope", "")
    return tuple(sorted(set(s.split()))) if isinstance(s, str) else ()


# ---------------------------------------------------------------------------------------- token người dùng
@dataclass(frozen=True)
class UserToken:
    sub: str
    username: str | None
    tenant: str | None
    scopes: tuple
    azp: str | None
    exp: int
    iat: int
    jti: str | None
    kid: str


async def verify_user_token(token: str, *, jwks: JwksCache, issuer: str, audience: str, clients: list | tuple,
                            now: float | None = None, prefix: str = "user_token") -> UserToken:
    now = time.time() if now is None else now
    h = _header(token, prefix)
    if h.get("alg") != ALG:
        raise IdentityError(f"{prefix}_alg_not_allowed", f"alg={h.get('alg')!r}")
    kid = h.get("kid")
    if not kid:
        raise IdentityError(f"{prefix}_kid_missing")
    key = await _key(jwks, kid, prefix)
    if key is None:
        raise IdentityError(f"{prefix}_kid_unknown", f"kid={kid} {unverified_summary(token)}")
    c = _decode(token, key, prefix, ["sub", "iss", "aud", "exp", "iat"])
    if c.get("iss") != issuer:
        raise IdentityError(f"{prefix}_issuer_mismatch", f"iss={c.get('iss')!r}")
    if c.get("typ") != "Bearer":
        raise IdentityError(f"{prefix}_type_invalid", f"typ={c.get('typ')!r} (cần access token)")
    _times(c, prefix, now, USER_MAX_TTL_S)
    aud = c.get("aud")
    auds = [aud] if isinstance(aud, str) else aud if isinstance(aud, list) else []
    if audience not in auds:
        raise IdentityError(f"{prefix}_audience_mismatch", f"aud={auds} expected⊇{audience}")
    if c.get("azp") not in clients:
        raise IdentityError(f"{prefix}_client_not_allowed", f"azp={c.get('azp')!r}")
    if "act" in c:
        raise IdentityError(f"{prefix}_already_delegated", "token người dùng có act")
    if not isinstance(c.get("sub"), str) or not c["sub"]:
        raise IdentityError(f"{prefix}_claim_missing", "sub")
    tenant = c.get("tenant")
    return UserToken(c["sub"], c.get("preferred_username"), tenant if isinstance(tenant, str) else None,
                     _scopes(c), c.get("azp"), int(c["exp"]), int(c["iat"]), c.get("jti"), kid)


# ----------------------------------------------------------------------------------------- token ủy quyền
@dataclass(frozen=True)
class Delegation:
    sub: str
    actor: str
    audience: str
    scopes: tuple
    tenant: str | None
    jti: str
    exp: int
    iat: int
    kid: str
    cnf_x5t: str
    username: str | None = None
    subject_issuer: str | None = None
    extra: dict = field(default_factory=dict)


async def verify_delegation(token: str, *, jwks: JwksCache, sts_id: str, self_id: str, caller_id: str,
                            presenter_x5t: str | None, jti_cache: JtiCache, now: float | None = None,
                            max_ttl: int = DELEGATION_TTL_S) -> Delegation:
    p = "delegation"
    now = time.time() if now is None else now
    h = _header(token, p)
    if h.get("alg") != ALG:
        raise IdentityError(f"{p}_alg_not_allowed", f"alg={h.get('alg')!r} {unverified_summary(token)}")
    if h.get("typ") != DELEGATION_TYP:
        raise IdentityError(f"{p}_typ_invalid", f"không phải token ủy quyền: {unverified_summary(token)}")
    kid = h.get("kid")
    if not kid:
        raise IdentityError(f"{p}_kid_missing")
    key = await _key(jwks, kid, p)
    if key is None:
        raise IdentityError(f"{p}_kid_unknown", f"kid={kid} không có trong JWKS của sts")
    c = _decode(token, key, p, ["iss", "sub", "aud", "exp", "iat", "jti", "act", "cnf", "scope"])
    if c.get("iss") != sts_id:
        raise IdentityError(f"{p}_issuer_untrusted", f"iss={c.get('iss')!r}")
    _times(c, p, now, max_ttl, DELEGATION_LEEWAY_S)
    aud = c.get("aud")
    if not isinstance(aud, str):
        raise IdentityError(f"{p}_audience_not_single", f"aud={aud!r}")
    if aud != self_id:
        raise IdentityError(f"{p}_audience_mismatch", f"aud={aud} expected={self_id}")
    act = c.get("act")
    if not isinstance(act, dict) or not isinstance(act.get("sub"), str):
        raise IdentityError(f"{p}_actor_missing", f"act={act!r}")
    if "act" in act:
        raise IdentityError(f"{p}_chain_not_allowed", "act lồng (chuỗi ủy quyền nhiều bước) không được hỗ trợ")
    if act["sub"] != caller_id:
        raise IdentityError(f"{p}_actor_mismatch", f"act.sub={act['sub']} caller={caller_id}")
    cnf = c.get("cnf")
    x5t = cnf.get("x5t#S256") if isinstance(cnf, dict) else None
    if not isinstance(x5t, str) or not x5t:
        raise IdentityError(f"{p}_cnf_missing")
    if presenter_x5t is None or not hmac.compare_digest(x5t.encode(), presenter_x5t.encode()):
        raise IdentityError(f"{p}_cnf_mismatch",
                            f"cnf.x5t#S256={x5t[:12]}… presenter={(presenter_x5t or '-')[:12]}…")
    if not isinstance(c.get("sub"), str) or not c["sub"]:
        raise IdentityError(f"{p}_claim_missing", "sub")
    jti = c.get("jti")
    if not isinstance(jti, str) or len(jti) < 16:
        raise IdentityError(f"{p}_jti_invalid")
    if jti_cache.seen_or_add(jti, float(c["exp"]), now):
        raise IdentityError(f"{p}_jti_replay", f"jti={jti[:8]}…")
    tenant = c.get("tenant")
    return Delegation(c["sub"], act["sub"], aud, _scopes(c), tenant if isinstance(tenant, str) else None, jti,
                      int(c["exp"]), int(c["iat"]), kid, x5t, c.get("preferred_username"), c.get("sub_iss"))
