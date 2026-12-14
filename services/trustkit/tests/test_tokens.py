"""Token người dùng (Keycloak) và token ủy quyền (sts): mọi bước từ chối có mã lý do (D5, AT-10)."""
import asyncio
import time

import jwt as pyjwt
import pytest
from pki import ORDER, PAYMENT, REPORT, STS
from tokenkit import KC_ISS, Issuer, delegation, delegation_claims, forge_none, user_claims

from trustkit import tokens
from trustkit.spiffeid import IdentityError

CLIENTS = ["shop-web", "shop-cli"]
X5T = "x5t-of-order-svc-svid-aaaaaaaaaaaaaaaa"


def run(c):
    return asyncio.run(c)


@pytest.fixture(scope="module")
def kc():
    return Issuer()


@pytest.fixture(scope="module")
def sts():
    return Issuer()


def vu(kc, tok, audience=ORDER):
    return run(tokens.verify_user_token(tok, jwks=kc.cache(), issuer=KC_ISS, audience=audience, clients=CLIENTS))


def code_of(fn):
    with pytest.raises(IdentityError) as e:
        fn()
    return e.value.code


# ------------------------------------------------------------------------------------------ người dùng
def test_user_token_ok(kc):
    u = vu(kc, kc.sign(user_claims()))
    assert u.sub == "u-alice" and u.tenant == "t-alpha" and "payments:create" in u.scopes and u.username == "alice"


@pytest.mark.parametrize("kw,code", [
    ({"iss": "https://evil/realms/nt2205"}, "user_token_issuer_mismatch"),
    ({"typ": "ID"}, "user_token_type_invalid"),                              # ID token không phải access token
    ({"typ": "Refresh"}, "user_token_type_invalid"),
    ({"aud": ["account"]}, "user_token_audience_mismatch"),                  # token cấp cho client khác
    ({"aud": REPORT}, "user_token_audience_mismatch"),
    ({"azp": "evil-client"}, "user_token_client_not_allowed"),
    ({"exp": int(time.time()) - 120, "iat": int(time.time()) - 420}, "user_token_expired"),
    ({"iat": int(time.time()) + 600, "exp": int(time.time()) + 900}, "user_token_iat_future"),
    ({"act": {"sub": ORDER}}, "user_token_already_delegated"),
])
def test_user_token_rejections(kc, kw, code):
    assert code_of(lambda: vu(kc, kc.sign(user_claims(**kw)))) == code


def test_user_token_alg_none(kc):
    assert code_of(lambda: vu(kc, forge_none(user_claims()))) == "user_token_alg_not_allowed"


def test_user_token_hs256_key_confusion(kc):
    # Kẻ tấn công ký HS256 bằng "bí mật" = khóa công khai — chỉ ES256 được chấp nhận
    tok = pyjwt.encode(user_claims(), "public-key-as-secret", algorithm="HS256", headers={"kid": kc.kid})
    assert code_of(lambda: vu(kc, tok)) == "user_token_alg_not_allowed"


def test_user_token_signed_by_other_key(kc):
    other = Issuer()
    tok = other.sign(user_claims(), header={"kid": kc.kid})  # kid của realm, khóa khác
    assert code_of(lambda: vu(kc, tok)) == "user_token_signature_invalid"


def test_user_token_unknown_kid(kc):
    assert code_of(lambda: vu(kc, Issuer().sign(user_claims()))) == "user_token_kid_unknown"


def test_user_token_embedded_jwk_ignored(kc):
    other = Issuer()
    tok = other.sign(user_claims(), header={"jwk": other.jwk, "kid": other.kid})
    assert code_of(lambda: vu(kc, tok)) == "user_token_kid_unknown"


def test_jwks_fetch_failure_is_deny(kc):
    async def boom():
        raise OSError("keycloak down")
    with pytest.raises(IdentityError) as e:
        run(tokens.verify_user_token(kc.sign(user_claims()), jwks=tokens.JwksCache(boom), issuer=KC_ISS,
                                     audience=ORDER, clients=CLIENTS))
    assert e.value.code == "user_token_jwks_unavailable"


# -------------------------------------------------------------------------------------------- ủy quyền
def vd(sts, tok, *, caller=ORDER, presenter=X5T, cache=None, self_id=PAYMENT):
    return run(tokens.verify_delegation(tok, jwks=sts.cache(), sts_id=STS, self_id=self_id, caller_id=caller,
                                        presenter_x5t=presenter, jti_cache=cache or tokens.JtiCache()))


def test_delegation_ok(sts):
    d = vd(sts, delegation(sts, X5T))
    assert (d.sub, d.actor, d.audience, d.scopes, d.tenant) == ("u-alice", ORDER, PAYMENT, ("payments:create",), "t-alpha")
    assert d.exp - d.iat == 120


def test_at10_forwarded_keycloak_token_rejected(sts, kc):
    """Token Keycloak của người dùng chuyển nguyên tới payment-svc: không phải token ủy quyền."""
    tok = kc.sign(user_claims())
    with pytest.raises(IdentityError) as e:
        vd(sts, tok)
    assert e.value.code == "delegation_typ_invalid"
    assert f"'aud': ['{ORDER}', 'account']" in e.value.detail and "'act': 'absent'" in e.value.detail


def test_keycloak_token_relabelled_typ_still_rejected(sts, kc):
    tok = kc.sign(user_claims(), header={"typ": tokens.DELEGATION_TYP})  # đổi typ nhưng không có khóa sts
    assert code_of(lambda: vd(sts, tok)) == "delegation_kid_unknown"


@pytest.mark.parametrize("kw,code", [
    ({"iss": "https://keycloak/realms/nt2205"}, "delegation_issuer_untrusted"),
    ({"aud": REPORT}, "delegation_audience_mismatch"),
    ({"aud": [PAYMENT, REPORT]}, "delegation_audience_not_single"),
    ({"aud": [PAYMENT]}, "delegation_audience_not_single"),
    ({"act": {"sub": REPORT}}, "delegation_actor_mismatch"),
    ({"act": {"sub": ORDER, "act": {"sub": "x"}}}, "delegation_chain_not_allowed"),
    ({"act": "order-svc"}, "delegation_actor_missing"),
    ({"cnf": {"x5t#S256": "other-cert-thumbprint"}}, "delegation_cnf_mismatch"),
    ({"cnf": {}}, "delegation_cnf_missing"),
    ({"exp": int(time.time()) + 3600}, "delegation_ttl_too_long"),
    ({"exp": int(time.time()) - 60, "iat": int(time.time()) - 180, "nbf": None}, "delegation_expired"),
    # quá hạn 6 s: leeway token ủy quyền chỉ 5 s (với 30 s, token 2 phút dùng được 2,5 phút — lỗi GĐ4 AT11-17 lần 1)
    ({"exp": int(time.time()) - 6, "iat": int(time.time()) - 126, "nbf": None}, "delegation_expired"),
    ({"jti": "short"}, "delegation_jti_invalid"),
])
def test_delegation_rejections(sts, kw, code):
    assert code_of(lambda: vd(sts, delegation(sts, X5T, **kw))) == code


@pytest.mark.parametrize("missing", ["act", "cnf", "jti", "scope", "aud", "sub"])
def test_delegation_required_claims(sts, missing):
    c = delegation_claims(X5T)
    del c[missing]
    tok = sts.sign(c, header={"typ": tokens.DELEGATION_TYP})
    assert code_of(lambda: vd(sts, tok)) == "delegation_claim_missing"


def test_delegation_used_by_other_workload(sts):
    """report-svc (được xác thực) trình token đánh cắp: act.sub ≠ caller."""
    assert code_of(lambda: vd(sts, delegation(sts, X5T), caller=REPORT)) == "delegation_actor_mismatch"


def test_delegation_from_other_replica_same_id(sts):
    """Pod order-svc khác (cùng SPIFFE ID, khóa/chứng chỉ khác) dùng token cấp cho pod này: cnf không khớp."""
    assert code_of(lambda: vd(sts, delegation(sts, X5T), presenter="x5t-of-another-replica")) == "delegation_cnf_mismatch"


def test_delegation_no_presenter_cert(sts):
    assert code_of(lambda: vd(sts, delegation(sts, X5T), presenter=None)) == "delegation_cnf_mismatch"


def test_delegation_one_time_jti(sts):
    cache = tokens.JtiCache()
    tok = delegation(sts, X5T)
    vd(sts, tok, cache=cache)
    assert code_of(lambda: vd(sts, tok, cache=cache)) == "delegation_jti_replay"


def test_delegation_rejected_jti_not_consumed(sts):
    """Token bị từ chối ở bước trước (cnf) không làm "cháy" jti — người giữ hợp lệ vẫn dùng được."""
    cache = tokens.JtiCache()
    tok = delegation(sts, X5T)
    assert code_of(lambda: vd(sts, tok, presenter="other", cache=cache)) == "delegation_cnf_mismatch"
    vd(sts, tok, cache=cache)


def test_delegation_wrong_typ_jwt_svid_shape(sts):
    tok = sts.sign(delegation_claims(X5T))  # typ JWT (như JWT-SVID) dù đúng khóa sts
    assert code_of(lambda: vd(sts, tok)) == "delegation_typ_invalid"


def test_delegation_alg_none(sts):
    assert code_of(lambda: vd(sts, forge_none(delegation_claims(X5T)))) == "delegation_alg_not_allowed"


def test_delegation_signature_tampered(sts):
    tok = delegation(sts, X5T)
    h, p, s = tok.split(".")
    c = delegation_claims(X5T, scope="payments:create payments:refund")
    import base64
    import json
    p2 = base64.urlsafe_b64encode(json.dumps(c).encode()).rstrip(b"=").decode()
    assert code_of(lambda: vd(sts, f"{h}.{p2}.{s}")) == "delegation_signature_invalid"


def test_jwks_ignores_non_es256_keys(sts):
    keys = tokens.JwksCache.parse(sts.jwks())
    assert list(keys) == [sts.kid]
