"""Track D: RFC 9421 + Content-Digest + JWT-SVID — mọi bước từ chối của Verifier (07-crypto-design §3.3)."""
import base64
import datetime as dt
import json
import time

import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from pki import GATEWAY, ORDER, PAYMENT, REPORT, Authority, self_signed_svid

from trustkit import httpsig
from trustkit.source import StaticSource
from trustkit.spiffeid import IdentityError, PeerPolicy

LOGICAL = "https://payment-svc.shop.svc"
BODY = json.dumps({"order_id": "o-1", "amount": 1999, "currency": "VND"}).encode()


@pytest.fixture
def env(ca):
    order = StaticSource(ca.svid(ORDER), jwt_key=ca.jwt_key)
    payment = StaticSource(ca.svid(PAYMENT), jwt_key=ca.jwt_key)
    ver = httpsig.Verifier(self_id=PAYMENT, logical_base=LOGICAL, policy=PeerPolicy("nt2205.lab", [ORDER]),
                           source=payment)
    return order, payment, ver


def signed(src, *, body=BODY, headers=None, aud=PAYMENT, target=LOGICAL + "/payments", method="POST", **kw):
    h = {"content-type": "application/json", "x-user": "alice"} if headers is None else headers
    return httpsig.sign(src.current(), method=method, target_uri=target, headers=h, body=body,
                        jwt_svid=src.fetch_jwt_svid(aud), **kw)


def code(ver, h, body=BODY, path="/payments", method="POST", now=None):
    with pytest.raises(IdentityError) as ei:
        ver.verify(method, path, h, body, now=now)
    return ei.value.code


def test_roundtrip(env):
    order, _, ver = env
    h = signed(order)
    c = ver.verify("POST", "/payments", h, BODY)
    assert c.spiffe_id == ORDER and c.x5t == order.current().x5t and c.expires - c.created == 60
    assert {"@method", "@target-uri", "content-digest", "workload-identity", "workload-certificate",
            "content-type", "x-user"} <= set(c.covered)
    assert h["signature-input"].startswith('wsig=("@method" "@target-uri" "content-digest"')
    assert 'alg="ecdsa-p256-sha256"' in h["signature-input"] and 'tag="nt2205-s2s"' in h["signature-input"]


def _sig_base(h: dict, method: str, target: str) -> bytes:
    """Dựng lại signature base theo RFC 9421 §2.5, độc lập với thư viện."""
    inner = h["signature-input"].split("=", 1)[1]
    comps = inner[inner.index("(") + 1: inner.index(")")].split()
    lines = []
    for c in comps:
        name = c.strip('"')
        val = {"@method": method, "@target-uri": target}.get(name, h.get(name))
        lines.append(f'"{name}": {val.strip()}')
    lines.append(f'"@signature-params": {inner}')
    return "\n".join(lines).encode()


def test_wire_format_independent_check(env):
    order, _, _ = env
    h = signed(order)
    sig = base64.b64decode(h["signature"].split("=:", 1)[1].rstrip(":"))
    assert len(sig) == 64  # r || s, RFC 9421 §3.3.4
    der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
    order.current().leaf.public_key().verify(der, _sig_base(h, "POST", LOGICAL + "/payments"),
                                             ec.ECDSA(hashes.SHA256()))
    import hashlib
    assert h["content-digest"] == "sha-256=:" + base64.b64encode(hashlib.sha256(BODY).digest()).decode() + ":"
    nonce = h["signature-input"].split('nonce="')[1].split('"')[0]
    assert len(base64.urlsafe_b64decode(nonce + "==")) == 16  # 128 bit
    keyid = h["signature-input"].split('keyid="')[1].split('"')[0]
    assert keyid == order.current().x5t


def test_replay_rejected(env):
    """AT-06: phát lại nguyên request đã ký (cùng nonce)."""
    order, _, ver = env
    h = signed(order)
    ver.verify("POST", "/payments", h, BODY)
    assert code(ver, h) == "nonce_replay"


def test_tampered_body(env):
    """AT-07: proxy sửa body, giữ nguyên Content-Digest đã ký."""
    order, _, ver = env
    assert code(ver, signed(order), body=BODY.replace(b"1999", b"9999")) == "content_digest_mismatch"


def test_tampered_body_and_recomputed_digest(env):
    order, _, ver = env
    h = signed(order)
    evil = BODY.replace(b"1999", b"9999")
    from http_message_signatures import ContentDigest
    h["content-digest"] = ContentDigest.create(evil)
    assert code(ver, h, body=evil) == "signature_invalid"


def test_tampered_x_user(env):
    """AT-07: proxy đổi header X-User (đã được ký)."""
    order, _, ver = env
    h = signed(order)
    h["x-user"] = "mallory"
    assert code(ver, h) == "signature_invalid"


def test_unsigned_identity_header_injected(env):
    """Proxy chèn X-User vào request vốn không có header này → header nhạy cảm không được ký → từ chối."""
    order, _, ver = env
    h = signed(order, headers={"content-type": "application/json"})
    h["x-user"] = "mallory"
    assert code(ver, h) == "signature_incomplete"


def test_bearer_only_is_useless(env):
    """AT-06: chỉ có JWT-SVID (bearer) đánh cắp, không có chữ ký."""
    order, _, ver = env
    h = {"content-type": "application/json", "workload-identity": order.fetch_jwt_svid(PAYMENT)}
    assert code(ver, h) == "signature_missing"


def test_stolen_jwt_with_attacker_key_and_victim_cert(env, ca):
    """AT-06: kẻ tấn công có JWT-SVID + chứng chỉ (công khai) của order-svc, ký bằng khóa của mình."""
    order, _, ver = env
    victim = signed(order)
    attacker = StaticSource(ca.svid(REPORT), jwt_key=ca.jwt_key)
    h = signed(attacker)
    h["workload-certificate"] = victim["workload-certificate"]
    h["workload-identity"] = victim["workload-identity"]
    h["signature-input"] = h["signature-input"].replace(attacker.current().x5t, order.current().x5t)
    assert code(ver, h) == "signature_invalid"


def test_stolen_jwt_with_attacker_own_svid(ca):
    """JWT-SVID của order-svc + chữ ký hợp lệ bằng SVID của chính kẻ tấn công (một caller được phép khác):
    sub của JWT ≠ SPIFFE ID của chứng chỉ ký → từ chối. Đây là ràng buộc bearer token ↔ khóa."""
    payment = StaticSource(ca.svid(PAYMENT), jwt_key=ca.jwt_key)
    ver = httpsig.Verifier(self_id=PAYMENT, logical_base=LOGICAL, source=payment,
                           policy=PeerPolicy("nt2205.lab", [ORDER, GATEWAY]))
    order = StaticSource(ca.svid(ORDER), jwt_key=ca.jwt_key)
    gw = StaticSource(ca.svid(GATEWAY), jwt_key=ca.jwt_key)
    h = httpsig.sign(gw.current(), method="POST", target_uri=LOGICAL + "/payments", headers={}, body=BODY,
                     jwt_svid=order.fetch_jwt_svid(PAYMENT))
    assert code(ver, h) == "jwt_sub_mismatch"


def test_caller_not_allowed(env, ca):
    """report-svc ký đúng bằng SVID của chính nó: chain hợp lệ nhưng không thuộc allowed_callers."""
    _, _, ver = env
    rep = StaticSource(ca.svid(REPORT), jwt_key=ca.jwt_key)
    assert code(ver, signed(rep)) == "spiffe_id_not_allowed"


def test_jwt_wrong_audience(env):
    order, _, ver = env
    assert code(ver, signed(order, aud="spiffe://nt2205.lab/ns/shop/sa/report-svc")) == "jwt_audience_mismatch"


def test_jwt_multiple_audiences(env, ca):
    order, _, ver = env
    now = int(time.time())
    tok = pyjwt.encode({"sub": ORDER, "aud": [PAYMENT, REPORT], "iat": now, "exp": now + 300}, ca.jwt_key,
                       algorithm="ES256", headers={"kid": "test-kid"})
    h = httpsig.sign(order.current(), method="POST", target_uri=LOGICAL + "/payments", headers={}, body=BODY,
                     jwt_svid=tok)
    assert code(ver, h) == "jwt_audience_not_single"


@pytest.mark.parametrize("alg,key", [("HS256", b"k" * 32), ("none", None)])
def test_jwt_algorithm_confusion(env, alg, key):
    order, _, ver = env
    now = int(time.time())
    tok = pyjwt.encode({"sub": ORDER, "aud": PAYMENT, "iat": now, "exp": now + 300}, key, algorithm=alg,
                       headers={"kid": "test-kid"})
    h = httpsig.sign(order.current(), method="POST", target_uri=LOGICAL + "/payments", headers={}, body=BODY,
                     jwt_svid=tok)
    assert code(ver, h) == "jwt_alg_not_allowed"


def test_jwt_signed_by_unknown_key(env):
    order, _, ver = env
    now = int(time.time())
    tok = pyjwt.encode({"sub": ORDER, "aud": PAYMENT, "iat": now, "exp": now + 300},
                       ec.generate_private_key(ec.SECP256R1()), algorithm="ES256", headers={"kid": "test-kid"})
    h = httpsig.sign(order.current(), method="POST", target_uri=LOGICAL + "/payments", headers={}, body=BODY,
                     jwt_svid=tok)
    assert code(ver, h) == "jwt_signature_invalid"


def test_jwt_expired(env, ca):
    order, _, ver = env
    old = int(time.time()) - 400
    tok = pyjwt.encode({"sub": ORDER, "aud": PAYMENT, "iat": old, "exp": old + 300}, ca.jwt_key, algorithm="ES256",
                       headers={"kid": "test-kid"})
    h = httpsig.sign(order.current(), method="POST", target_uri=LOGICAL + "/payments", headers={}, body=BODY,
                     jwt_svid=tok)
    assert code(ver, h) == "jwt_expired"


def test_signature_too_old(env):
    order, _, ver = env
    h = signed(order, created=int(time.time()) - 200)
    assert code(ver, h) in ("signature_too_old", "signature_expired")


def test_signature_created_in_future(env):
    order, _, ver = env
    assert code(ver, signed(order, created=int(time.time()) + 300)) == "signature_created_future"


def test_signature_window_too_long(env):
    order, _, ver = env
    assert code(ver, signed(order, window_s=3600)) == "signature_window_too_long"


def test_request_signed_for_another_service(env):
    """Request ký cho report-svc (@target-uri khác) đem sang payment-svc."""
    order, _, ver = env
    h = signed(order, target="https://report-svc.shop.svc/payments")
    assert code(ver, h) == "signature_invalid"


def test_method_or_path_changed(env):
    order, _, ver = env
    assert code(ver, signed(order), path="/payments/refund") == "signature_invalid"
    assert code(ver, signed(order), method="PUT") == "signature_invalid"


def test_expired_certificate(env, ca):
    """AT-05 ở lớp ứng dụng: SVID hết hạn (khóa vẫn đúng) không dùng để ký được."""
    _, _, ver = env
    now = dt.datetime.now(dt.timezone.utc)
    old = StaticSource(ca.svid(ORDER, not_before=now - dt.timedelta(hours=2), not_after=now - dt.timedelta(seconds=5)),
                       jwt_key=ca.jwt_key)
    assert code(ver, signed(old)) == "cert_expired"


def test_self_signed_certificate(env, ca):
    """AT-03 ở lớp ứng dụng."""
    _, _, ver = env
    rogue = StaticSource(self_signed_svid(ORDER, [ca.root]), jwt_key=ca.jwt_key)
    assert code(ver, signed(rogue)) == "chain_untrusted"


def test_other_trust_domain(env, ca):
    _, _, ver = env
    evil = StaticSource(self_signed_svid("spiffe://evil.lab/ns/shop/sa/order-svc", [ca.root]), jwt_key=ca.jwt_key)
    assert code(ver, signed(evil)) == "chain_untrusted"
    nc = StaticSource(ca.svid("spiffe://evil.lab/ns/shop/sa/order-svc"), jwt_key=ca.jwt_key)
    assert code(ver, signed(nc)) == "name_constraints_violation"


def test_missing_intermediates(env):
    order, _, ver = env
    h = signed(order)
    del h["workload-certificate-chain"]
    assert code(ver, h) == "chain_untrusted"


def test_duplicate_security_header(env):
    order, _, ver = env
    h = list(signed(order).items()) + [("X-User", "mallory")]
    assert code(ver, h) == "header_duplicated"


def test_malformed_certificate_header(env):
    order, _, ver = env
    h = signed(order)
    h["workload-certificate"] = "not-a-cert"
    assert code(ver, h) == "workload_certificate_malformed"


def test_nonce_cache_scoped_and_expiring():
    c = httpsig.NonceCache(ttl_s=90, max_entries=3)
    assert not c.seen_or_add("k1", "n", now=1000)
    assert c.seen_or_add("k1", "n", now=1050)
    assert not c.seen_or_add("k2", "n", now=1050)       # nonce gắn với keyid
    assert not c.seen_or_add("k1", "n", now=1091)       # hết TTL (90 s > cửa sổ chữ ký 60 s + lệch 30 s)
    c.seen_or_add("a", "1", now=1091)
    with pytest.raises(IdentityError):                  # đầy và chưa có gì hết hạn → fail-closed
        c.seen_or_add("b", "2", now=1091)


def test_cert_rotation_on_caller_side(env, ca):
    """Bên gọi xoay SVID: chữ ký bằng khóa mới, keyid mới; request cũ vẫn bị chặn bởi nonce."""
    order, _, ver = env
    h1 = signed(order)
    c1 = ver.verify("POST", "/payments", h1, BODY)
    order.set(ca.svid(ORDER))
    h2 = signed(order)
    c2 = ver.verify("POST", "/payments", h2, BODY)
    assert c2.x5t != c1.x5t and c2.x5t == order.current().x5t and c2.spiffe_id == c1.spiffe_id == ORDER
    assert code(ver, h1) == "nonce_replay"
