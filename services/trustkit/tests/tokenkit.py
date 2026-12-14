"""Phát token giả lập cho test: "Keycloak" (realm key EC P-256) và "sts" (khóa ký cục bộ thay Vault Transit)."""
from __future__ import annotations

import base64
import json
import os
import time

import jwt as pyjwt
from cryptography.hazmat.primitives.asymmetric import ec
from pki import ORDER, PAYMENT, STS

from trustkit import tokens
from trustkit.sts import ec_public_jwk

KC_ISS = "https://keycloak-keycloakx-http.security.svc:8443/realms/nt2205"


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class Issuer:
    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        from cryptography.hazmat.primitives import serialization as ser
        pem = self.key.public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo).decode()
        self.jwk = ec_public_jwk(pem)
        self.kid = self.jwk["kid"]

    def jwks(self) -> dict:
        return {"keys": [self.jwk, {"kty": "RSA", "kid": "rsa-ignored", "n": "AQAB", "e": "AQAB", "use": "sig"}]}

    def cache(self) -> tokens.JwksCache:
        async def fetch():
            return self.jwks()
        return tokens.JwksCache(fetch)

    def sign(self, claims: dict, *, header: dict | None = None, key=None) -> str:
        h = {"alg": "ES256", "typ": "JWT", "kid": self.kid, **(header or {})}
        return pyjwt.encode(claims, key or self.key, algorithm="ES256", headers=h)


def user_claims(**kw) -> dict:
    now = int(time.time())
    c = {"iss": KC_ISS, "sub": "u-alice", "aud": [ORDER, "account"], "azp": "shop-cli", "typ": "Bearer",
         "iat": now, "exp": now + 300, "jti": "kc-" + b64url(os.urandom(8)), "preferred_username": "alice",
         "tenant": "t-alpha", "scope": "openid orders:create payments:create payments:read"}
    c.update(kw)
    return {k: v for k, v in c.items() if v is not None}


def delegation_claims(x5t: str, **kw) -> dict:
    now = int(time.time())
    c = {"iss": STS, "sub": "u-alice", "aud": PAYMENT, "act": {"sub": ORDER}, "scope": "payments:create",
         "tenant": "t-alpha", "iat": now, "nbf": now, "exp": now + 120, "jti": b64url(os.urandom(16)),
         "cnf": {"x5t#S256": x5t}}
    c.update(kw)
    return {k: v for k, v in c.items() if v is not None}


def delegation(issuer: Issuer, x5t: str, **kw) -> str:
    return issuer.sign(delegation_claims(x5t, **kw), header={"typ": tokens.DELEGATION_TYP})


def forge_none(claims: dict) -> str:
    return (b64url(json.dumps({"alg": "none", "typ": "JWT"}).encode()) + "." +
            b64url(json.dumps(claims).encode()) + ".")
