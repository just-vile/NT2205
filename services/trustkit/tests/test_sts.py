"""STS RFC 8693: token phát ra đúng hình dạng (sub/act/aud/scope/TTL/cnf), mọi cách khuếch đại quyền bị từ chối (AT-11)."""
import asyncio
import time

import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from pki import GATEWAY, ORDER, PAYMENT, REPORT, STS
from tokenkit import KC_ISS, Issuer, b64url, user_claims

from trustkit import tokens
from trustkit.pep import Decision
from trustkit.source import StaticSource
from trustkit.sts import GRANT, TT_ACCESS, TT_JWT, ExchangeError, StsCore

DELEGABLE = {(ORDER, PAYMENT): {"payments:create", "payments:read"}}


class LocalSigner:
    """Thay Vault Transit: cùng giao diện, chữ ký JWS r‖s."""

    def __init__(self):
        self.iss = Issuer()
        self.signed = 0

    async def current(self):
        return self.iss.kid, 3

    async def sign(self, si: bytes, version: int) -> str:
        assert version == 3
        r, s = decode_dss_signature(self.iss.key.sign(si, ec.ECDSA(hashes.SHA256())))
        self.signed += 1
        return b64url(r.to_bytes(32, "big") + s.to_bytes(32, "big"))

    async def public_key(self, kid):
        return self.iss.key.public_key() if kid == self.iss.kid else None


class Env:
    def __init__(self, ca, pdp_down=False):
        self.ca = ca
        self.kc = Issuer()
        self.signer = LocalSigner()
        self.calls = []
        self.sts_src = StaticSource(ca.svid(STS), jwt_key=ca.jwt_key)
        self.order_src = StaticSource(ca.svid(ORDER), jwt_key=ca.jwt_key)
        self.report_src = StaticSource(ca.svid(REPORT), jwt_key=ca.jwt_key)
        self.pdp_down = pdp_down
        jw = self.kc.cache()

        async def verify_user(tok, *, audience, now=None):
            return await tokens.verify_user_token(tok, jwks=jw, issuer=KC_ISS, audience=audience,
                                                  clients=["shop-cli", "shop-web"], now=now)

        async def authorize(**kw):
            self.calls.append(kw)
            if self.pdp_down:
                return Decision(False, "pdp_unavailable", None)
            if kw["caller"] != ORDER:
                return Decision(False, "caller_not_permitted", "1.0.0")
            ex = kw["exchange"]
            allowed = DELEGABLE.get((kw["caller"], ex["audience"]))
            if allowed is None:
                return Decision(False, "exchange_target_not_allowed", "1.0.0")
            if not set(ex["scopes"]) <= allowed:
                return Decision(False, "exchange_scope_not_delegable", "1.0.0")
            return Decision(True, "ok", "1.0.0", "P7", tuple(sorted(ex["scopes"])))

        self.core = StsCore(sts_id=STS, trust_domain="nt2205.lab", jwt_issuer=None, source=self.sts_src,
                            verify_user=verify_user, authorize=authorize, signer=self.signer,
                            name_of=lambda s: None)

    def form(self, *, src=None, scope="payments:create", audience=(PAYMENT,), user=None, **kw):
        src = src or self.order_src
        f = {"grant_type": [GRANT], "subject_token": [self.kc.sign(user or user_claims())],
             "subject_token_type": [TT_ACCESS], "actor_token": [src._fetch_jwt(STS)], "actor_token_type": [TT_JWT],
             "audience": list(audience)}
        if scope is not None:
            f["scope"] = scope if isinstance(scope, list) else [scope]
        for k, v in kw.items():
            if v is None:
                f.pop(k, None)
            else:
                f[k] = v if isinstance(v, list) else [v]
        return f

    def exchange(self, form, peer=ORDER, peer_x5t="x5t-order"):
        return asyncio.run(self.core.exchange(form, peer_id=peer, peer_x5t=peer_x5t, trace_id="t" * 32))

    def error(self, form, **kw):
        with pytest.raises(ExchangeError) as e:
            self.exchange(form, **kw)
        return e.value


@pytest.fixture
def env(ca):
    return Env(ca)


def test_issued_token_shape(env):
    t0 = int(time.time())
    out = env.exchange(env.form())
    h = pyjwt.get_unverified_header(out.token)
    assert h == {"alg": "ES256", "typ": tokens.DELEGATION_TYP, "kid": env.signer.iss.kid}
    c = pyjwt.decode(out.token, env.signer.iss.key.public_key(), algorithms=["ES256"], audience=PAYMENT)
    assert c["iss"] == STS and c["sub"] == "u-alice" and c["act"] == {"sub": ORDER}
    assert c["aud"] == PAYMENT and c["scope"] == "payments:create" and c["tenant"] == "t-alpha"
    assert c["exp"] - c["iat"] == 120 and abs(c["iat"] - t0) <= 2
    assert c["cnf"] == {"x5t#S256": "x5t-order"} and len(c["jti"]) >= 22
    assert out.key_version == 3 and out.decision.policy_version == "1.0.0"


def test_roundtrip_payment_verifies(env):
    out = env.exchange(env.form())

    async def fetch():
        return {"keys": [env.signer.iss.jwk]}
    d = asyncio.run(tokens.verify_delegation(out.token, jwks=tokens.JwksCache(fetch), sts_id=STS, self_id=PAYMENT,
                                             caller_id=ORDER, presenter_x5t="x5t-order", jti_cache=tokens.JtiCache()))
    assert d.sub == "u-alice" and d.actor == ORDER and d.scopes == ("payments:create",)


def test_scope_narrowed_and_pdp_input(env):
    env.exchange(env.form(scope="payments:read"))
    call = env.calls[-1]
    assert call["caller"] == ORDER and call["action"] == "exchange" and call["tenant"] == "t-alpha"
    assert call["exchange"]["scopes"] == ["payments:read"]
    assert set(call["exchange"]["subject_scopes"]) == {"openid", "orders:create", "payments:create", "payments:read"}


# ----------------------------------------------------------------------------- AT-11: khuếch đại quyền
def test_at11_scope_wider_than_subject(env):
    e = env.error(env.form(scope="payments:create payments:refund"))
    assert (e.error, e.reason) == ("invalid_scope", "scope_exceeds_subject")
    assert env.signer.signed == 0 and env.calls == []   # từ chối trước khi hỏi PDP, không ký gì


def test_at11_user_without_payment_scope(env):
    e = env.error(env.form(user=user_claims(scope="openid reports:read", sub="u-carol")))
    assert e.reason == "scope_exceeds_subject"


def test_at11_scope_not_delegable(env):
    e = env.error(env.form(scope="orders:create"))  # người dùng có, nhưng không ủy quyền cho payment-svc
    assert (e.error, e.reason) == ("invalid_scope", "exchange_scope_not_delegable")


@pytest.mark.parametrize("aud", [REPORT, GATEWAY, STS, ORDER])
def test_at11_wrong_audience(env, aud):
    e = env.error(env.form(audience=(aud,)))
    assert (e.error, e.reason) == ("invalid_target", "exchange_target_not_allowed")
    assert env.signer.signed == 0


def test_two_audiences_rejected(env):
    e = env.error(env.form(audience=(PAYMENT, REPORT)))
    assert (e.error, e.reason) == ("invalid_target", "audience_not_single")


def test_scope_required(env):
    assert env.error(env.form(scope=None)).reason == "scope_required"


def test_resource_param_rejected(env):
    assert env.error(env.form(resource="https://payment-svc.shop.svc")).reason == "resource_not_supported"


# --------------------------------------------------------------------------------------------- actor
def test_actor_required(env):
    e = env.error(env.form(actor_token=None, actor_token_type=None))
    assert (e.error, e.reason) == ("invalid_request", "actor_token_required")


def test_stolen_actor_token_from_other_peer(env, ca):
    """JWT-SVID của order-svc bị report-svc đánh cắp, report-svc gọi sts bằng mTLS của nó."""
    e = env.error(env.form(), peer=REPORT, peer_x5t="x5t-report")
    assert (e.error, e.reason) == ("invalid_grant", "actor_mismatch")


def test_actor_token_wrong_audience(env):
    f = env.form()
    f["actor_token"] = [env.order_src._fetch_jwt(PAYMENT)]
    assert env.error(f).reason == "actor_jwt_audience_mismatch"


def test_actor_token_not_jwt_svid(env):
    f = env.form()
    f["actor_token"] = [env.kc.sign(user_claims())]
    assert env.error(f).reason.startswith("actor_jwt_")


def test_report_svc_cannot_exchange(env):
    e = env.error(env.form(src=env.report_src, user=user_claims(aud=[REPORT])), peer=REPORT)
    assert (e.status, e.error, e.reason) == (403, "unauthorized_client", "caller_not_permitted")


# ------------------------------------------------------------------------------------------- subject
def test_subject_token_for_other_client(env):
    e = env.error(env.form(user=user_claims(aud=["account"])))
    assert (e.error, e.reason) == ("invalid_grant", "subject_token_audience_mismatch")


def test_subject_token_already_delegated(env):
    e = env.error(env.form(user=user_claims(act={"sub": GATEWAY})))
    assert e.reason == "subject_token_already_delegated"


def test_subject_token_expired(env):
    now = int(time.time())
    e = env.error(env.form(user=user_claims(iat=now - 900, exp=now - 600)))
    assert e.reason == "subject_token_expired"


def test_subject_token_is_delegation_token(env):
    """Không được đổi tiếp token ủy quyền (không chuỗi ủy quyền)."""
    f = env.form()
    f["subject_token"] = [env.exchange(env.form()).token]
    assert env.error(f).error == "invalid_grant"


def test_subject_without_tenant(env):
    assert env.error(env.form(user=user_claims(tenant=None))).reason == "subject_token_tenant_missing"


# ------------------------------------------------------------------------------------------ tham số
@pytest.mark.parametrize("kw,reason", [
    ({"grant_type": "client_credentials"}, "grant_type_not_token_exchange"),
    ({"subject_token_type": "urn:ietf:params:oauth:token-type:id_token"}, "subject_token_type_unsupported"),
    ({"actor_token_type": TT_ACCESS}, "actor_token_type_unsupported"),
    ({"subject_token": None}, "subject_token_missing"),
    ({"scope": ["payments:create", "payments:read"]}, "parameter_repeated"),
    ({"requested_token_type": "urn:ietf:params:oauth:token-type:refresh_token"}, "requested_token_type_unsupported"),
])
def test_bad_parameters(env, kw, reason):
    assert env.error(env.form(**kw)).reason == reason


def test_pdp_down_fail_closed(ca):
    env = Env(ca, pdp_down=True)
    e = env.error(env.form())
    assert (e.status, e.error, e.reason) == (503, "temporarily_unavailable", "pdp_unavailable")
    assert env.signer.signed == 0
