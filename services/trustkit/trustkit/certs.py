"""Xác minh X.509-SVID nhận ở lớp ứng dụng (header Workload-Certificate, Track D) về trust bundle.

Dùng bộ xác minh của OpenSSL qua pyOpenSSL (cùng engine với handshake TLS): X509_STRICT, name constraints
URI (Intermediate Vault chỉ được ký trong `nt2205.lab`), pathlen, thời hạn. Bộ xác minh của `cryptography`
không dùng được vì từ chối chain có name constraint kiểu URI ("unsupported name constraint").
"""
from __future__ import annotations

import datetime as dt

from cryptography import x509
from OpenSSL import crypto

from .spiffeid import IdentityError, SpiffeID, check_leaf_profile, from_certificate

_REASONS = [
    ("certificate has expired", "cert_expired"),
    ("certificate is not yet valid", "cert_not_yet_valid"),
    ("permitted subtree violation", "name_constraints_violation"),
    ("unable to get local issuer certificate", "chain_untrusted"),
    ("unable to get issuer certificate", "chain_untrusted"),
    ("self-signed certificate", "chain_untrusted"),
    ("self signed certificate", "chain_untrusted"),
]


def verify_svid(leaf: x509.Certificate, intermediates, roots, at: dt.datetime | None = None) -> SpiffeID:
    """Path validation leaf → intermediates (không tin) → roots (bundle). Trả SPIFFE ID của leaf."""
    if not roots:
        raise IdentityError("chain_untrusted", "empty trust bundle")
    store = crypto.X509Store()
    for r in roots:
        store.add_cert(crypto.X509.from_cryptography(r))
    store.set_flags(crypto.X509StoreFlags.X509_STRICT)
    if at is not None:
        store.set_time(at)
    ctx = crypto.X509StoreContext(store, crypto.X509.from_cryptography(leaf),
                                  [crypto.X509.from_cryptography(c) for c in intermediates])
    try:
        ctx.verify_certificate()
    except crypto.X509StoreContextError as e:
        msg = str(e).lower()
        code = next((c for needle, c in _REASONS if needle in msg), "chain_invalid")
        raise IdentityError(code, str(e)[:200]) from None
    check_leaf_profile(leaf)
    return from_certificate(leaf)
