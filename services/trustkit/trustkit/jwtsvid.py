"""Xác minh JWT-SVID (M6, 07-crypto-design §3.2).

  * chỉ ES256 (khóa JWT của SPIRE là P-256); từ chối none / HS* / RS* (chống nhầm thuật toán);
  * khóa lấy theo `kid` từ bundle JWT của trust domain (Workload API); bỏ qua jwk / jku / x5u / x5c trong header;
  * `aud` là MỘT giá trị và đúng bằng SPIFFE ID của bên nhận; `sub` là SPIFFE ID trong trust domain;
  * `exp`, `iat` bắt buộc; lệch đồng hồ ±30 s; TTL ≤ 5 phút (+ dung sai);
  * `iss` khớp issuer cấu hình (nếu cấu hình).
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Callable

import jwt as pyjwt

from .spiffeid import IdentityError, SpiffeID, parse

ALLOWED_ALGS = ("ES256",)
LEEWAY_S = 30
MAX_TTL_S = 300 + 15


@dataclass(frozen=True)
class JwtClaims:
    sub: SpiffeID
    aud: str
    exp: int
    iat: int
    kid: str


def validate(token: str, *, audience: str, trust_domain: str, authorities: Callable[[bool], dict],
             issuer: str | None = None, now: float | None = None) -> JwtClaims:
    try:
        header = pyjwt.get_unverified_header(token)
    except pyjwt.PyJWTError as e:
        raise IdentityError("jwt_malformed", str(e)[:200]) from None
    alg = header.get("alg")
    if alg not in ALLOWED_ALGS:
        raise IdentityError("jwt_alg_not_allowed", f"alg={alg!r}")
    kid = header.get("kid")
    if not kid:
        raise IdentityError("jwt_kid_missing")
    key = authorities(False).get(kid) or authorities(True).get(kid)  # kid lạ: làm mới bundle một lần
    if key is None:
        raise IdentityError("jwt_kid_unknown", f"kid={kid}")
    now = time.time() if now is None else now
    try:
        claims = pyjwt.decode(
            token, key, algorithms=list(ALLOWED_ALGS),
            options={"require": ["sub", "aud", "exp", "iat"], "verify_aud": False, "verify_exp": False,
                     "verify_iat": False, "verify_nbf": False, "verify_iss": False})
    except pyjwt.InvalidSignatureError:
        raise IdentityError("jwt_signature_invalid") from None
    except pyjwt.MissingRequiredClaimError as e:
        raise IdentityError("jwt_claim_missing", str(e)) from None
    except pyjwt.PyJWTError as e:
        raise IdentityError("jwt_invalid", str(e)[:200]) from None
    exp, iat = claims["exp"], claims["iat"]
    if not isinstance(exp, (int, float)) or not isinstance(iat, (int, float)):
        raise IdentityError("jwt_invalid", "exp/iat not numeric")
    if now >= exp + LEEWAY_S:
        raise IdentityError("jwt_expired", f"exp={int(exp)} now={int(now)}")
    if iat > now + LEEWAY_S:
        raise IdentityError("jwt_iat_future", f"iat={int(iat)} now={int(now)}")
    if exp - iat > MAX_TTL_S:
        raise IdentityError("jwt_ttl_too_long", f"ttl={int(exp - iat)}s")
    if "nbf" in claims and claims["nbf"] > now + LEEWAY_S:
        raise IdentityError("jwt_not_yet_valid")
    aud = claims["aud"]
    auds = [aud] if isinstance(aud, str) else list(aud) if isinstance(aud, list) else []
    if len(auds) != 1:
        raise IdentityError("jwt_audience_not_single", f"aud={auds}")
    if auds[0] != audience:
        raise IdentityError("jwt_audience_mismatch", f"aud={auds[0]} expected={audience}")
    if issuer is not None and claims.get("iss") != issuer:
        raise IdentityError("jwt_issuer_mismatch", f"iss={claims.get('iss')!r}")
    sub = parse(claims["sub"])
    if sub.trust_domain != trust_domain:
        raise IdentityError("jwt_trust_domain_mismatch", str(sub))
    return JwtClaims(sub=sub, aud=auds[0], exp=int(exp), iat=int(iat), kid=kid)
