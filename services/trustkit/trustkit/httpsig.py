"""Chữ ký request RFC 9421 + JWT-SVID + Content-Digest (RFC 9530) — Track D, cơ chế M7/M8 (07-crypto-design §3.3).

Bên gọi (sign):
    Content-Digest:             sha-256=:<b64(SHA-256(body))>:
    Workload-Identity:          <JWT-SVID, aud = SPIFFE ID bên nhận>
    Workload-Certificate:       :<b64(DER X.509-SVID leaf)>:
    Workload-Certificate-Chain: :<b64(DER CA SPIRE)>:, :<b64(DER Intermediate Vault)>:   (không tin, chỉ để dựng path)
    Signature-Input: wsig=("@method" "@target-uri" "content-digest" "workload-identity" "workload-certificate"
                           ["content-type"] ["authorization"] ["x-user"]);created=..;keyid="<x5t#S256>";
                           alg="ecdsa-p256-sha256";expires=created+60;nonce="<128 bit>";tag="nt2205-s2s"
    Signature:       wsig=:<r||s, 64 byte>:
  Ký bằng khóa riêng của X.509-SVID (P-256). `@target-uri` là URI LOGIC của bên nhận
  (https://payment-svc.shop.svc/payments), không phải URL thực tế: gateway / Kourier viết lại Host và scheme,
  nên cả hai phía cùng tính @target-uri theo tên logic trong registry — request ký cho service khác không
  verify được ở service này.

Bên nhận (Verifier.verify), từ chối ở bước đầu tiên thất bại, mỗi bước một mã lý do (log D3):
  0. đủ header; header an ninh không được lặp;
  1. Workload-Certificate: chain về bundle nt2205.lab (OpenSSL, name constraints), còn hạn, đúng 1 URI SAN,
     SPIFFE ID thuộc allowed_callers (exact);
  2. keyid = x5t#S256 của chứng chỉ đó; chữ ký hợp lệ với khóa công khai của chứng chỉ, phủ đủ thành phần
     bắt buộc + mọi header nhạy cảm có mặt (header danh tính do proxy chèn mà không được ký → từ chối);
  3. created trong ±30 s, chưa quá expires, expires - created ≤ 60 s; nonce ≥ 128 bit chưa thấy (cache 90 s
     theo keyid) — kiểm SAU chữ ký để rác không làm đầy cache;
  4. Content-Digest khớp body nhận được;
  5. JWT-SVID hợp lệ (jwtsvid.validate), aud = chính mình, sub = SPIFFE ID của Workload-Certificate.
     Bước này gắn bearer token với khóa: JWT-SVID đánh cắp mà không có khóa riêng của SVID là vô dụng (AT-06).
"""
from __future__ import annotations

import base64
import datetime as dt
import hmac
import os
import re
import threading
import time
from dataclasses import dataclass
from typing import Iterable, Mapping

from cryptography import x509
from http_message_signatures import (ContentDigest, HTTPMessageSigner, HTTPMessageVerifier,
                                     HTTPSignatureKeyResolver, InvalidSignature, algorithms)

from . import certs, jwtsvid
from .spiffeid import IdentityError, PeerPolicy
from .svid import Svid, b64url, x5t_s256

LABEL = "wsig"
TAG = "nt2205-s2s"
ALG = algorithms.ECDSA_P256_SHA256
WINDOW_S = 60
SKEW_S = 30
NONCE_TTL_S = 90
NONCE_MIN_CHARS = 22  # base64url của 16 byte = 128 bit
H_ID, H_CERT, H_CHAIN = "workload-identity", "workload-certificate", "workload-certificate-chain"
REQUIRED = ("@method", "@target-uri", "content-digest", H_ID, H_CERT)
COVER_IF_PRESENT = ("content-type", "authorization", "x-user")
CRITICAL = {"signature", "signature-input", "content-digest", H_ID, H_CERT, H_CHAIN, "authorization", "x-user",
            "content-type"}
SIG_HEADERS = ("content-digest", H_ID, H_CERT, H_CHAIN, "signature", "signature-input")


class _Msg:
    def __init__(self, method: str, url: str, headers: dict):
        self.method, self.url, self.headers = method, url, headers


class _Keys(HTTPSignatureKeyResolver):
    def __init__(self, keyid: str, private=None, public=None):
        self.keyid, self.private, self.public, self.asked = keyid, private, public, None

    def resolve_private_key(self, key_id: str):
        if key_id != self.keyid:
            raise KeyError(key_id)
        return self.private

    def resolve_public_key(self, key_id: str):
        self.asked = key_id
        return self.public if hmac.compare_digest(key_id.encode(), self.keyid.encode()) else None


def _sf_bytes(b: bytes) -> str:
    return ":" + base64.b64encode(b).decode() + ":"


_SF_BYTES = re.compile(r"^:([A-Za-z0-9+/]*={0,2}):$")


def _parse_sf_bytes(v: str) -> bytes:
    m = _SF_BYTES.match(v.strip())
    if not m:
        raise ValueError("not a structured-field byte sequence")
    return base64.b64decode(m.group(1), validate=True)


def _der(cert: x509.Certificate) -> bytes:
    from cryptography.hazmat.primitives.serialization import Encoding
    return cert.public_bytes(Encoding.DER)


def sign(svid: Svid, *, method: str, target_uri: str, headers: Mapping[str, str] | None, body: bytes,
         jwt_svid: str, created: int | None = None, nonce: str | None = None,
         window_s: int = WINDOW_S) -> dict:
    """Trả về toàn bộ header (chữ thường) cần gửi, gồm cả header gốc."""
    h = {k.lower(): v for k, v in (headers or {}).items()}
    for k in SIG_HEADERS:
        h.pop(k, None)
    h[H_ID] = jwt_svid
    h[H_CERT] = _sf_bytes(_der(svid.leaf))
    if svid.intermediates:
        h[H_CHAIN] = ", ".join(_sf_bytes(_der(c)) for c in svid.intermediates)
    h["content-digest"] = ContentDigest.create(body)
    covered = list(REQUIRED) + [c for c in COVER_IF_PRESENT if c in h]
    created = int(time.time()) if created is None else created
    nonce = nonce or b64url(os.urandom(16))
    keyid = svid.x5t
    signer = HTTPMessageSigner(signature_algorithm=ALG, key_resolver=_Keys(keyid, private=svid.key))
    msg = _Msg(method.upper(), target_uri, h)
    signer.sign(msg, key_id=keyid, created=dt.datetime.fromtimestamp(created, dt.timezone.utc),
                expires=dt.datetime.fromtimestamp(created + window_s, dt.timezone.utc), nonce=nonce,
                label=LABEL, tag=TAG, include_alg=True, covered_component_ids=covered, use_existing_digest=True)
    return {k.lower(): v for k, v in msg.headers.items()}


class NonceCache:
    """(keyid, nonce) đã thấy trong NONCE_TTL_S giây. Đầy → từ chối (fail-closed), không xóa bừa."""

    def __init__(self, ttl_s: int = NONCE_TTL_S, max_entries: int = 200_000):
        self.ttl, self.max = ttl_s, max_entries
        self._d: dict[tuple[str, str], float] = {}
        self._lock = threading.Lock()
        self._next_purge = 0.0

    def seen_or_add(self, keyid: str, nonce: str, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        with self._lock:
            if now >= self._next_purge or len(self._d) >= self.max:
                self._d = {k: exp for k, exp in self._d.items() if exp > now}
                self._next_purge = now + 5
            k = (keyid, nonce)
            exp = self._d.get(k)
            if exp is not None and exp > now:
                return True
            if len(self._d) >= self.max:
                raise IdentityError("nonce_cache_full")
            self._d[k] = now + self.ttl
            return False

    def __len__(self) -> int:
        return len(self._d)


@dataclass(frozen=True)
class Caller:
    spiffe_id: str
    serial: str
    x5t: str
    cert_not_after: float
    created: int
    expires: int
    nonce: str
    covered: tuple
    jwt_exp: int
    jwt_kid: str


def _invalid_sig_code(msg: str) -> str:
    m = msg.lower()
    for needle, code in [
        ("no signatures found", "signature_missing"),
        ("different labels", "signature_malformed"),
        ("must be", "signature_malformed"),
        ("in the future", "signature_created_future"),
        ("in the past", "signature_expired"),
        ("maximum allowable age", "signature_too_old"),
        ("missing a required", "signature_param_missing"),
        ("unexpected algorithm", "signature_alg_mismatch"),
        ("unexpected signature metadata", "signature_param_unexpected"),
        ("was not covered", "signature_incomplete"),
        ("unable to resolve verification key", "keyid_mismatch"),
    ]:
        if needle in m:
            return code
    return "signature_invalid"


class Verifier:
    def __init__(self, *, self_id: str, logical_base: str, policy: PeerPolicy, source,
                 nonce_cache: NonceCache | None = None, jwt_issuer: str | None = None):
        self.self_id = self_id
        self.logical_base = logical_base.rstrip("/")
        self.policy = policy
        self.source = source
        self.nonces = nonce_cache or NonceCache()
        self.jwt_issuer = jwt_issuer

    def verify(self, method: str, path_qs: str, headers: Iterable[tuple[str, str]] | Mapping[str, str],
               body: bytes, now: float | None = None) -> Caller:
        now = time.time() if now is None else now
        items = headers.items() if isinstance(headers, Mapping) else headers
        h: dict[str, str] = {}
        for k, v in items:
            k = k.lower()
            if k in h:
                if k in CRITICAL:
                    raise IdentityError("header_duplicated", k)
                h[k] = f"{h[k]}, {v}"
            else:
                h[k] = v
        # 0. đủ thành phần
        if "signature" not in h or "signature-input" not in h:
            raise IdentityError("signature_missing", "no Signature / Signature-Input")
        for name, code in ((H_CERT, "workload_certificate_missing"), (H_ID, "workload_identity_missing"),
                           ("content-digest", "content_digest_missing")):
            if name not in h:
                raise IdentityError(code)
        # 1. chứng chỉ của bên ký → bundle → exact SPIFFE ID
        try:
            leaf = x509.load_der_x509_certificate(_parse_sf_bytes(h[H_CERT]))
            chain = [x509.load_der_x509_certificate(_parse_sf_bytes(p))
                     for p in h.get(H_CHAIN, "").split(",") if p.strip()]
        except Exception as e:
            raise IdentityError("workload_certificate_malformed", str(e)[:120]) from None
        sid = certs.verify_svid(leaf, chain, self.source.current().bundle,
                                at=dt.datetime.fromtimestamp(now, dt.timezone.utc))
        self.policy.check(sid)
        x5t = x5t_s256(leaf)
        # 2. chữ ký (keyid = x5t của chứng chỉ, khóa = khóa công khai của chứng chỉ)
        keys = _Keys(x5t, public=leaf.public_key())
        v = HTTPMessageVerifier(signature_algorithm=ALG, key_resolver=keys)
        v.max_clock_skew = dt.timedelta(seconds=SKEW_S)
        required = list(REQUIRED) + [c for c in COVER_IF_PRESENT if c in h]
        msg = _Msg(method.upper(), self.logical_base + path_qs, h)
        try:
            res = v.verify(msg, max_age=dt.timedelta(seconds=WINDOW_S), expect_tag=TAG,
                           require_components=required)
        except InvalidSignature as e:
            code = _invalid_sig_code(str(e))
            if code == "keyid_mismatch" and keys.asked is not None:
                raise IdentityError(code, f"keyid={keys.asked} cert x5t#S256={x5t}") from None
            detail = str(e).strip() or ("ECDSA P-256 verify failed: signature base changed after signing "
                                        "or signature not made with the key of Workload-Certificate")
            raise IdentityError(code, detail[:200]) from None
        if len(res) != 1:
            raise IdentityError("signature_ambiguous", f"{len(res)} signatures with tag {TAG}")
        p = res[0].parameters
        created, expires, nonce = p.get("created"), p.get("expires"), p.get("nonce")
        # 3. độ tươi + chống phát lại
        if expires is None:
            raise IdentityError("signature_param_missing", "expires")
        if expires - created > WINDOW_S:
            raise IdentityError("signature_window_too_long", f"{expires - created}s")
        if now > expires + SKEW_S:
            raise IdentityError("signature_expired", f"expires={expires} now={int(now)}")
        if not isinstance(nonce, str) or len(nonce) < NONCE_MIN_CHARS:
            raise IdentityError("nonce_missing" if not nonce else "nonce_too_short")
        if self.nonces.seen_or_add(x5t, nonce, now):
            raise IdentityError("nonce_replay", f"nonce={nonce[:8]}… keyid={x5t[:8]}…")
        # 4. body
        try:
            parsed = ContentDigest._parse(h["content-digest"])
        except Exception as e:
            raise IdentityError("content_digest_malformed", str(e)[:120]) from None
        if "sha-256" not in parsed:
            raise IdentityError("content_digest_alg", f"members={sorted(parsed)}")
        try:
            ContentDigest.verify(h["content-digest"], body)
        except Exception:
            raise IdentityError("content_digest_mismatch", f"body {len(body)} byte") from None
        # 5. JWT-SVID gắn với chứng chỉ đã ký request
        claims = jwtsvid.validate(h[H_ID], audience=self.self_id, trust_domain=self.policy.trust_domain,
                                  authorities=self.source.jwt_authorities, issuer=self.jwt_issuer, now=now)
        if claims.sub != sid:
            raise IdentityError("jwt_sub_mismatch", f"jwt sub={claims.sub} cert={sid}")
        return Caller(str(sid), format(leaf.serial_number, "x"), x5t, leaf.not_valid_after_utc.timestamp(),
                      int(created), int(expires), nonce,
                      tuple(str(k).split(";")[0].strip('"') for k in res[0].covered_components), claims.exp, claims.kid)
