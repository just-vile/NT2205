"""TLS client tới các server KHÔNG có SVID trong ns security: Vault, OPA (PDP), Keycloak.

Chứng chỉ server của chúng do pki_int (Vault) cấp, chain về Root CA offline — chính là trust bundle của
nt2205.lab mà Workload API trả về. Vì vậy service kiểm chúng bằng bundle (không có file CA riêng), cộng
kiểm tên DNS (check_hostname) và chỉ TLS 1.3. Không trình chứng chỉ client (các server này không mTLS;
danh tính bên gọi đi theo JWT-SVID với Vault, theo input đã xác thực với OPA).

Một PDP/Vault/Keycloak giả trong cụm (DNS/Service bị trỏ sai, pod `rogue` nghe cùng cổng) không có chứng
chỉ khớp tên do pki_int cấp → handshake thất bại → PEP từ chối (fail-closed), STS không ký.
"""
from __future__ import annotations

import ssl
import threading

from cryptography.hazmat.primitives import serialization


class ServerTLS:
    def __init__(self, source):
        self.source = source
        self._lock = threading.Lock()
        self._ctx: ssl.SSLContext | None = None
        self._gen = -1

    def context(self) -> ssl.SSLContext:
        svid = self.source.current()
        with self._lock:
            if self._ctx is None or self._gen != svid.generation:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
                ctx.verify_mode = ssl.CERT_REQUIRED
                ctx.check_hostname = True
                ctx.verify_flags |= ssl.VERIFY_X509_STRICT
                ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_PARTIAL_CHAIN", 0)
                ctx.load_verify_locations(cadata="".join(
                    a.public_bytes(serialization.Encoding.PEM).decode() for a in svid.bundle))
                self._ctx, self._gen = ctx, svid.generation
            return self._ctx
