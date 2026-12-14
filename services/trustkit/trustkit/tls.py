"""mTLS bằng X.509-SVID với `ssl` của Python (OpenSSL 3) — Track C, cơ chế M5 (07-crypto-design §3.1).

Mỗi SSLContext:
  1. chỉ TLS 1.3 (minimum = maximum = TLSv1_3), CERT_REQUIRED ở CẢ HAI phía;
  2. trust store CHỈ có bundle `nt2205.lab` từ Workload API (không load_default_certs), X509_STRICT,
     tắt PARTIAL_CHAIN (một CA trung gian không bao giờ được coi là trust anchor);
  3. check_hostname = False (SVID không có DNS SAN). Ngay sau handshake, TRƯỚC khi đọc/ghi byte ứng dụng,
     `_SpiffeMixin.do_handshake` lấy chứng chỉ peer, đòi đúng một URI SAN và so khớp CHÍNH XÁC với
     PeerPolicy (client: ID bên bị gọi theo route; server: allowed_callers). Sai → SpiffePeerError, kết
     nối bị đóng, sự kiện `authn` (decision=deny, reason=...) ghi vào log (D3);
  4. khóa riêng nạp qua memfd (vùng nhớ ẩn danh, /proc/self/fd/N), không chạm đĩa; không session ticket.

Xoay vòng: `ServerContexts` dựng SSLContext mới cho mỗi SVID mới và đổi context cho kết nối MỚI ngay trong
callback SNI (OpenSSL gọi callback này với mọi ClientHello, kể cả khi không có SNI). Kết nối cũ giữ khóa
cũ tới khi đóng; server_app còn từ chối request trên kết nối có chứng chỉ peer đã hết hạn.
`ClientContexts` dựng lại context theo generation của SVID.

Giới hạn của `ssl` (đã ghi trong 06-crypto-req §3): không có callback kiểm tra trong lúc handshake, nên với
peer sai ID handshake vẫn hoàn tất rồi mới bị đóng; không có byte ứng dụng nào được xử lý.
"""
from __future__ import annotations

import os
import ssl
import tempfile
import time
from dataclasses import dataclass
from typing import Callable

from cryptography import x509

from . import events
from .spiffeid import IdentityError, PeerPolicy, check_leaf_profile, from_certificate, parse
from .svid import Svid, x5t_s256


@dataclass(frozen=True)
class PeerInfo:
    spiffe_id: str
    serial: str
    not_after: float
    x5t: str
    tls_version: str | None = None
    cipher: str | None = None


class SpiffePeerError(ssl.SSLCertVerificationError):
    """Peer có chứng chỉ chain hợp lệ nhưng danh tính không được phép (hoặc sai profile SVID)."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"spiffe peer rejected: {code}: {detail}")
        self.code = code
        self.detail = detail


def _handshake_reason(e: ssl.SSLError) -> tuple[str, str]:
    """Mã lý do ổn định cho lỗi handshake do OpenSSL báo."""
    vmsg = getattr(e, "verify_message", None)
    text = f"{getattr(e, 'reason', '') or ''} {vmsg or ''} {e}".lower()
    table = [
        ("certificate has expired", "cert_expired"),
        ("certificate is not yet valid", "cert_not_yet_valid"),
        ("unable to get local issuer certificate", "chain_untrusted"),
        ("self-signed certificate", "chain_untrusted"),
        ("self signed certificate", "chain_untrusted"),
        ("unable to get issuer certificate", "chain_untrusted"),
        ("permitted subtree violation", "name_constraints_violation"),
        ("peer did not return a certificate", "no_client_certificate"),
        ("certificate required", "no_client_certificate"),
        ("unsupported protocol", "tls_version_rejected"),
        ("wrong version number", "tls_version_rejected"),
        ("no protocols available", "tls_version_rejected"),
        ("protocol version", "tls_version_rejected"),
        ("unknown ca", "peer_rejected_our_chain"),
        ("bad certificate", "peer_rejected_our_certificate"),
        ("certificate verify failed", "chain_invalid"),
        ("http request", "not_tls"),
    ]
    for needle, code in table:
        if needle in text:
            return code, (vmsg or getattr(e, "reason", None) or str(e))[:200]
    return "tls_handshake_failed", (vmsg or getattr(e, "reason", None) or str(e))[:200]


class _SpiffeMixin:
    spiffe_peer: PeerInfo | None = None

    def do_handshake(self, *a, **kw):  # noqa: D401
        ctx = self.context
        try:
            super().do_handshake(*a, **kw)
        except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
            raise
        except ssl.SSLError as e:
            code, detail = _handshake_reason(e)
            _decision(ctx, "deny", code, detail, None)
            raise
        der = self.getpeercert(binary_form=True)
        if not der:  # không thể xảy ra với CERT_REQUIRED, vẫn kiểm cho chắc
            _decision(ctx, "deny", "no_peer_certificate", "", None)
            raise SpiffePeerError("no_peer_certificate")
        cert = x509.load_der_x509_certificate(der)
        claimed = None
        try:
            check_leaf_profile(cert)
            sid = from_certificate(cert)
            claimed = str(sid)
            ctx._tk_policy.check(sid)
        except IdentityError as e:
            _decision(ctx, "deny", e.code, e.detail, claimed, serial=format(cert.serial_number, "x"))
            raise SpiffePeerError(e.code, e.detail) from None
        cipher = self.cipher()
        self.spiffe_peer = PeerInfo(claimed, format(cert.serial_number, "x"),
                                    cert.not_valid_after_utc.timestamp(), x5t_s256(cert),
                                    self.version(), cipher[0] if cipher else None)
        if ctx._tk_log_allow:
            _decision(ctx, "allow", "ok", "", claimed, serial=self.spiffe_peer.serial,
                      tls_version=self.version(), cipher=self.spiffe_peer.cipher)


class SpiffeSSLObject(_SpiffeMixin, ssl.SSLObject):
    """Dùng cho asyncio (uvicorn server, httpx.AsyncClient)."""


class SpiffeSSLSocket(_SpiffeMixin, ssl.SSLSocket):
    """Dùng cho socket chặn (httpx.Client, CLI)."""


def _decision(ctx, decision: str, reason: str, detail: str, peer: str | None, **kw) -> None:
    rec = dict(layer="tls", role=ctx._tk_role, decision=decision, reason=reason, detail=detail,
               peer_spiffe_id=peer, expected=sorted(ctx._tk_policy.allowed), local_serial=ctx._tk_serial, **kw)
    cb = ctx._tk_on_event
    if cb:
        cb(rec)
    else:
        events.emit("authn", **rec)


def _write_all(fd: int, data: bytes) -> None:
    while data:
        n = os.write(fd, data)
        data = data[n:]


def _load_cert_chain(ctx: ssl.SSLContext, svid: Svid) -> None:
    chain, key = svid.chain_pem.encode(), svid.key_pem()
    if hasattr(os, "memfd_create"):  # Linux: không có file trên đĩa, fd đóng ngay sau khi OpenSSL đọc
        fds = [os.memfd_create("svid-chain", os.MFD_CLOEXEC), os.memfd_create("svid-key", os.MFD_CLOEXEC)]
        try:
            _write_all(fds[0], chain)
            _write_all(fds[1], key)
            ctx.load_cert_chain(f"/proc/self/fd/{fds[0]}", f"/proc/self/fd/{fds[1]}")
        finally:
            for fd in fds:
                os.close(fd)
    else:  # chỉ cho máy dev không phải Linux (pytest trên Windows/macOS)
        with tempfile.TemporaryDirectory() as d:
            c, k = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
            for p, data in ((c, chain), (k, key)):
                fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                try:
                    _write_all(fd, data)
                finally:
                    os.close(fd)
            ctx.load_cert_chain(c, k)


def make_context(svid: Svid, policy: PeerPolicy, *, server: bool, log_allow: bool = False,
                 on_event: Callable[[dict], None] | None = None) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    if not server:
        ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.verify_flags |= ssl.VERIFY_X509_STRICT
    if hasattr(ssl, "VERIFY_X509_PARTIAL_CHAIN"):
        ctx.verify_flags &= ~ssl.VERIFY_X509_PARTIAL_CHAIN
    ctx.options |= ssl.OP_NO_TICKET | ssl.OP_NO_COMPRESSION
    if not svid.bundle:
        raise ValueError("empty trust bundle")
    ctx.load_verify_locations(cadata=svid.bundle_pem)
    _load_cert_chain(ctx, svid)
    ctx.sslobject_class = SpiffeSSLObject
    ctx.sslsocket_class = SpiffeSSLSocket
    ctx._tk_policy = policy
    ctx._tk_role = "server" if server else "client"
    ctx._tk_serial = svid.serial
    ctx._tk_generation = svid.generation
    ctx._tk_log_allow = log_allow
    ctx._tk_on_event = on_event
    return ctx


class ServerContexts:
    """SSLContext phía server, tự đổi sang SVID mới cho kết nối mới (callback SNI)."""

    def __init__(self, source, policy: PeerPolicy, *, log_allow: bool = False, on_event=None):
        self.source, self.policy, self.log_allow, self.on_event = source, policy, log_allow, on_event
        self.current = self._build(source.current())
        self.base = self.current
        self.base.sni_callback = self._sni
        self.reloads = 0
        source.subscribe(self._on_svid)

    def _build(self, svid: Svid) -> ssl.SSLContext:
        return make_context(svid, self.policy, server=True, log_allow=self.log_allow, on_event=self.on_event)

    def _on_svid(self, svid: Svid) -> None:
        old = self.current
        self.current = self._build(svid)  # gán tham chiếu là nguyên tử; kết nối mới thấy context mới
        self.reloads += 1
        events.emit("tls_context_reloaded", role="server", generation=svid.generation,
                    prev_serial=old._tk_serial, serial=svid.serial, policy=sorted(self.policy.allowed))

    def _sni(self, sslobj, server_name, ctx):
        cur = self.current
        if cur is not ctx:
            sslobj.context = cur
        return None


class ClientContexts:
    """SSLContext phía client theo route (ID bên bị gọi mong đợi), dựng lại khi SVID đổi."""

    def __init__(self, source, *, log_allow: bool = False, on_event=None):
        self.source, self.log_allow, self.on_event = source, log_allow, on_event
        self._cache: dict[frozenset, ssl.SSLContext] = {}

    def for_peers(self, expected: frozenset | set | list | tuple | str) -> ssl.SSLContext:
        svid = self.source.current()
        key = frozenset([expected] if isinstance(expected, str) else expected)
        ctx = self._cache.get(key)
        if ctx is None or ctx._tk_generation != svid.generation:
            tds = {parse(k).trust_domain for k in key}
            if len(tds) != 1:
                raise ValueError(f"expected peers span several trust domains: {sorted(tds)}")
            ctx = make_context(svid, PeerPolicy(tds.pop(), key), server=False,
                               log_allow=self.log_allow, on_event=self.on_event)
            self._cache[key] = ctx
        return ctx


def peer_expired(peer: PeerInfo | None, now: float | None = None) -> bool:
    return peer is not None and (now or time.time()) >= peer.not_after
