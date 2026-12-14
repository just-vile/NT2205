"""GĐ5 — envelope encryption (M11, CR-09/10/11, SR-10, AT-12b) với Transit giả lập khóa derived của Vault.

FakeTransit mô phỏng đúng hành vi đã kiểm trên Vault 2.2.2 (docs/GD5/README.md §3): khóa aes256-gcm96 `derived`
→ khóa con HKDF-SHA256 theo `context`; sai context → 400 "cipher: message authentication failed"; rewrap nhận
context, đổi sang phiên bản mới nhất mà không trả DEK; min_decryption_version chặn phiên bản cũ.
"""
import asyncio
import base64
import io
import json
import os

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from trustkit import events
from trustkit.envelope import Envelope, EnvelopeError, Sealed, context
from trustkit.vault import VaultError


class FakeTransit:
    def __init__(self, allowed: bool = True):
        self.versions = {1: AESGCM.generate_key(bit_length=256)}
        self.min_decryption_version = 1
        self.allowed = allowed
        self.plaintext_dek_returned_by_rewrap = 0

    def _sub(self, v: int, ctx: bytes) -> bytes:
        return HKDF(hashes.SHA256(), 32, salt=None, info=ctx).derive(self.versions[v])

    def _check(self):
        if not self.allowed:
            raise VaultError(403, "1 error occurred:\n\t* permission denied\n\n")

    def rotate(self):
        self.versions[max(self.versions) + 1] = AESGCM.generate_key(bit_length=256)

    async def encrypt(self, key, plaintext, ctx):
        self._check()
        v = max(self.versions)
        n = os.urandom(12)
        return f"vault:v{v}:" + base64.b64encode(n + AESGCM(self._sub(v, ctx)).encrypt(n, plaintext, None)).decode(), v

    async def decrypt(self, key, ct, ctx):
        self._check()
        _, ver, b = ct.split(":", 2)
        v = int(ver[1:])
        if v < self.min_decryption_version:
            raise VaultError(400, "ciphertext or signature version is disallowed by policy (too old)")
        raw = base64.b64decode(b)
        try:
            return AESGCM(self._sub(v, ctx)).decrypt(raw[:12], raw[12:], None)
        except Exception:
            raise VaultError(400, "cipher: message authentication failed") from None

    async def rewrap_batch(self, key, items):
        out = []
        for ct, ctx in items:
            try:
                dek = await self.decrypt(key, ct, ctx)
                out.append(((await self.encrypt(key, dek, ctx))[0], None))
            except VaultError as e:
                out.append((None, e.msg))
        return out


@pytest.fixture(autouse=True)
def quiet():
    buf = io.StringIO()
    events.set_sink(buf)
    yield buf
    import sys
    events.set_sink(sys.stdout)


def run(c):
    return asyncio.run(c)


def seal(env, pt=b'{"amount":120000}', tenant="t-alpha", pid="p-0011223344556677"):
    return run(env.seal(pt, tenant=tenant, payment_id=pid))


def test_roundtrip_and_format():
    t = FakeTransit()
    env = Envelope(t)
    s = seal(env)
    assert s.alg == "A256GCM" and s.aad_version == "v1" and s.kek_version == 1 and len(s.nonce) == 12
    assert s.wdek.startswith("vault:v1:") and len(s.ct) == len(b'{"amount":120000}') + 16
    assert run(env.open(s, tenant="t-alpha", payment_id="p-0011223344556677")) == b'{"amount":120000}'
    assert "dek" not in json.dumps(s.describe()).lower().replace("wdek", "")


def test_fresh_dek_and_nonce_per_record():
    env = Envelope(FakeTransit())
    a, b = seal(env), seal(env)
    assert a.nonce != b.nonce and a.ct != b.ct and a.wdek != b.wdek


def test_context_is_unambiguous():
    with pytest.raises(EnvelopeError):
        context("t-alpha|p-1", "x")
    with pytest.raises(EnvelopeError):
        context("", "p-1")
    assert context("t-alpha", "p-1") == b"nt2205/payments/v1|t-alpha|p-1"


@pytest.mark.parametrize("tenant,pid,why", [
    ("t-beta", "p-0011223344556677", "đổi tenant"),
    ("t-alpha", "p-ffffffffffffffff", "đổi payment_id"),
])
def test_wrong_context_fails_at_wrap_layer(tenant, pid, why):
    env = Envelope(FakeTransit())
    s = seal(env)
    with pytest.raises(EnvelopeError) as ei:
        run(env.open(s, tenant=tenant, payment_id=pid))
    assert ei.value.reason == "vault_cipher_auth_failed", why


def test_swap_ciphertext_between_records_fails():
    """AT-12b: lấy ct + nonce của bản ghi B đặt vào bản ghi A (giữ wdek của A) → AES-GCM tag sai."""
    env = Envelope(FakeTransit())
    a = seal(env, b'{"amount":1}', pid="p-aaaaaaaaaaaaaaaa")
    b = seal(env, b'{"amount":999}', pid="p-bbbbbbbbbbbbbbbb")
    mixed = Sealed(a.alg, a.aad_version, b.nonce, b.ct, a.wdek, a.kek_version)
    with pytest.raises(EnvelopeError) as ei:
        run(env.open(mixed, tenant="t-alpha", payment_id="p-aaaaaaaaaaaaaaaa"))
    assert ei.value.reason == "dek_aead_auth_failed"
    # đổi trọn bộ (ct, nonce, wdek) của B sang hàng A → Vault từ chối giải bọc (context của A)
    whole = Sealed(b.alg, b.aad_version, b.nonce, b.ct, b.wdek, b.kek_version)
    with pytest.raises(EnvelopeError) as ei:
        run(env.open(whole, tenant="t-alpha", payment_id="p-aaaaaaaaaaaaaaaa"))
    assert ei.value.reason == "vault_cipher_auth_failed"


def test_tampered_ciphertext_fails():
    env = Envelope(FakeTransit())
    s = seal(env)
    bad = Sealed(s.alg, s.aad_version, s.nonce, bytes([s.ct[0] ^ 1]) + s.ct[1:], s.wdek, s.kek_version)
    with pytest.raises(EnvelopeError) as ei:
        run(env.open(bad, tenant="t-alpha", payment_id="p-0011223344556677"))
    assert ei.value.reason == "dek_aead_auth_failed"
    with pytest.raises(EnvelopeError):
        run(env.open(Sealed("A128CBC", "v1", s.nonce, s.ct, s.wdek, 1), tenant="t-alpha",
                     payment_id="p-0011223344556677"))


def test_permission_denied_is_reported(quiet):
    """AT-12 (mức thư viện): service không có quyền trên KEK → không bọc/giải bọc được, sự kiện key_use deny."""
    t = FakeTransit()
    s = seal(Envelope(t))
    t.allowed = False
    with pytest.raises(EnvelopeError) as ei:
        run(Envelope(t).open(s, tenant="t-alpha", payment_id="p-0011223344556677"))
    assert ei.value.reason == "vault_permission_denied"
    with pytest.raises(EnvelopeError):
        seal(Envelope(t))
    ev = [json.loads(x) for x in quiet.getvalue().splitlines() if '"key_use"' in x]
    assert [(e["op"], e["decision"], e["reason"]) for e in ev][-2:] == [
        ("unwrap", "deny", "vault_permission_denied"), ("wrap", "deny", "vault_permission_denied")]


def test_rotate_rewrap_keeps_data_ciphertext_and_retires_old_version():
    t = FakeTransit()
    env = Envelope(t)
    old = seal(env, b'{"amount":5}')
    t.rotate()
    new = seal(env, b'{"amount":6}', pid="p-1111111111111111")
    assert new.kek_version == 2
    # bản ghi cũ vẫn đọc được trước khi rewrap
    assert run(env.open(old, tenant="t-alpha", payment_id="p-0011223344556677")) == b'{"amount":5}'
    [(w2, err)] = run(t.rewrap_batch("payments-kek", [(old.wdek, context("t-alpha", "p-0011223344556677"))]))
    assert err is None and w2.startswith("vault:v2:")
    re = Sealed(old.alg, old.aad_version, old.nonce, old.ct, w2, 2)   # ct dữ liệu KHÔNG đổi
    t.min_decryption_version = 2
    assert run(env.open(re, tenant="t-alpha", payment_id="p-0011223344556677")) == b'{"amount":5}'
    with pytest.raises(EnvelopeError) as ei:   # wdek v1 (bản sao cũ, backup) không còn giải được
        run(env.open(old, tenant="t-alpha", payment_id="p-0011223344556677"))
    assert ei.value.reason == "vault_key_version_disallowed"
    # rewrap với context sai → lỗi, không đổi được ngữ cảnh khi xoay khóa
    [(w3, err)] = run(t.rewrap_batch("payments-kek", [(w2, context("t-beta", "p-0011223344556677"))]))
    assert w3 is None and "authentication failed" in err
