"""Envelope encryption cho dữ liệu thanh toán (GĐ5, M11, CR-09/10/11, SR-10).

Ghi (seal):
    ctx   = "nt2205/payments/v1|<tenant>|<payment_id>"          # ngữ cảnh bản ghi
    DEK   = AESGCM.generate_key(256)                            # CSPRNG, mỗi bản ghi một DEK
    nonce = os.urandom(12)                                      # 96 bit; DEK chỉ dùng một lần nên không lặp
    ct    = AES-256-GCM(DEK, nonce, plaintext, aad = ctx)       # tag 128 bit
    wdek  = Vault transit/encrypt/payments-kek(DEK, context = ctx)   → "vault:v<n>:…"
    lưu   {alg: A256GCM, aad_version: v1, nonce, ct, wdek, kek_version: n}

`payments-kek` là khóa Transit **derived** (HKDF-SHA256 theo `context`): ngữ cảnh bản ghi được ràng buộc ở CẢ
HAI lớp — lớp DEK (AAD của AES-GCM) và lớp bọc (khóa con của KEK). Chọn derived thay vì `associated_data`
vì đã kiểm trên Vault 2.2.2: `transit/rewrap` không nhận `associated_data` (ciphertext có AD không rewrap được,
buộc phải giải mã DEK ra ứng dụng khi xoay KEK), còn `context` của khóa derived thì rewrap nhận được.

Đọc (open): Vault giải bọc DEK với đúng context → AES-GCM giải mã với đúng AAD. Hoán đổi ciphertext/wdek giữa hai
bản ghi hoặc sửa tenant/payment_id → Vault 400 (cipher: message authentication failed) hoặc InvalidTag.

Giới hạn của Python: DEK là `bytes` bất biến — chỉ xóa tham chiếu, không bảo đảm xóa sạch bộ nhớ.
"""
from __future__ import annotations

import base64
import os
import re
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import events
from .vault import VaultError

ALG = "A256GCM"
AAD_VERSION = "v1"
CTX_PREFIX = "nt2205/payments/" + AAD_VERSION
_FIELD = re.compile(r"^[A-Za-z0-9._:@-]{1,64}$")


class EnvelopeError(Exception):
    def __init__(self, reason: str, detail: str = ""):
        super().__init__(reason)
        self.reason, self.detail = reason, detail


def context(tenant: str, payment_id: str) -> bytes:
    for name, v in (("tenant", tenant), ("payment_id", payment_id)):
        if not isinstance(v, str) or not _FIELD.match(v):  # không có "|" → không mơ hồ khi ghép
            raise EnvelopeError("context_invalid", name)
    return f"{CTX_PREFIX}|{tenant}|{payment_id}".encode()


@dataclass(frozen=True)
class Sealed:
    alg: str
    aad_version: str
    nonce: bytes
    ct: bytes
    wdek: str
    kek_version: int

    def describe(self) -> dict:
        """Mô tả an toàn để log/trả về (không có DEK; wdek chỉ prefix phiên bản)."""
        return {"alg": self.alg, "aad_version": self.aad_version, "kek_version": self.kek_version,
                "nonce_b64": base64.b64encode(self.nonce).decode(), "ct_bytes": len(self.ct),
                "wdek_prefix": ":".join(self.wdek.split(":")[:2])}


class Envelope:
    def __init__(self, vault, key: str = "payments-kek"):
        self.vault, self.key = vault, key

    def _emit(self, op: str, t0: float, ok: bool, **kw) -> None:
        events.emit("key_use", key_name=self.key, op=op, decision="allow" if ok else "deny",
                    ms=round((time.perf_counter() - t0) * 1000, 1), **kw)

    async def seal(self, plaintext: bytes, *, tenant: str, payment_id: str, trace_id: str | None = None) -> Sealed:
        ctx = context(tenant, payment_id)
        t0 = time.perf_counter()
        dek = AESGCM.generate_key(bit_length=256)
        nonce = os.urandom(12)
        ct = AESGCM(dek).encrypt(nonce, plaintext, ctx)
        try:
            wdek, ver = await self.vault.encrypt(self.key, dek, ctx)
        except VaultError as e:
            self._emit("wrap", t0, False, reason=e.code, detail=e.msg[:160], payment_id=payment_id, tenant=tenant,
                       trace_id=trace_id)
            raise EnvelopeError(e.code, e.msg[:160]) from None
        finally:
            del dek
        s = Sealed(ALG, AAD_VERSION, nonce, ct, wdek, ver)
        self._emit("wrap", t0, True, reason="ok", key_version=ver, payment_id=payment_id, tenant=tenant,
                   alg=ALG, aad_version=AAD_VERSION, trace_id=trace_id)
        return s

    async def open(self, s: Sealed, *, tenant: str, payment_id: str, trace_id: str | None = None) -> bytes:
        ctx = context(tenant, payment_id)
        t0 = time.perf_counter()
        if s.alg != ALG or s.aad_version != AAD_VERSION:
            self._emit("unwrap", t0, False, reason="alg_unsupported", payment_id=payment_id, tenant=tenant,
                       trace_id=trace_id)
            raise EnvelopeError("alg_unsupported", f"{s.alg}/{s.aad_version}")
        try:
            dek = await self.vault.decrypt(self.key, s.wdek, ctx)
        except VaultError as e:
            self._emit("unwrap", t0, False, reason=e.code, detail=e.msg[:160], key_version=s.kek_version,
                       payment_id=payment_id, tenant=tenant, trace_id=trace_id)
            raise EnvelopeError(e.code, e.msg[:160]) from None
        try:
            pt = AESGCM(dek).decrypt(s.nonce, s.ct, ctx)
        except InvalidTag:
            self._emit("unwrap", t0, False, reason="dek_aead_auth_failed", key_version=s.kek_version,
                       payment_id=payment_id, tenant=tenant, trace_id=trace_id)
            raise EnvelopeError("dek_aead_auth_failed", "AES-256-GCM tag không khớp (ct/nonce/AAD bị sửa)") from None
        finally:
            del dek
        self._emit("unwrap", t0, True, reason="ok", key_version=s.kek_version, payment_id=payment_id,
                   tenant=tenant, trace_id=trace_id)
        return pt
