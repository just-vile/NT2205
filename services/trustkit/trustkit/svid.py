"""Ảnh chụp bất biến của danh tính hiện hành: X.509-SVID (chain + khóa) và trust bundle của trust domain."""
from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .spiffeid import SpiffeID


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def x5t_s256(cert: x509.Certificate) -> str:
    """Thumbprint SHA-256 của DER (như `x5t#S256` trong JOSE / RFC 8705), base64url không padding."""
    return b64url(hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).digest())


def pem(certs) -> str:
    return "".join(c.public_bytes(serialization.Encoding.PEM).decode() for c in certs)


@dataclass(frozen=True)
class Svid:
    spiffe_id: SpiffeID
    chain: tuple            # leaf trước, sau đó CA trung gian (CA SPIRE, Intermediate Vault)
    key: ec.EllipticCurvePrivateKey = field(repr=False)
    bundle: tuple           # trust anchor của trust domain (Root CA offline)
    generation: int = 0     # tăng mỗi lần Workload API đẩy SVID/bundle mới

    @property
    def leaf(self) -> x509.Certificate:
        return self.chain[0]

    @property
    def intermediates(self) -> tuple:
        return tuple(self.chain[1:])

    @property
    def serial(self) -> str:
        return format(self.leaf.serial_number, "x")

    @property
    def not_after(self) -> float:
        return self.leaf.not_valid_after_utc.timestamp()

    @property
    def not_before(self) -> float:
        return self.leaf.not_valid_before_utc.timestamp()

    @property
    def x5t(self) -> str:
        return x5t_s256(self.leaf)

    @property
    def chain_pem(self) -> str:
        return pem(self.chain)

    @property
    def bundle_pem(self) -> str:
        return pem(self.bundle)

    def key_pem(self) -> bytes:
        """Chỉ dùng để nạp vào SSLContext (memfd); không ghi ra đĩa hay log."""
        return self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption())

    def describe(self) -> dict:
        leaf = self.leaf
        uris = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value \
            .get_values_for_type(x509.UniformResourceIdentifier)
        pub = leaf.public_key()
        return {
            "spiffe_id": str(self.spiffe_id), "uri_sans": uris, "serial": self.serial,
            "not_before": _iso(self.not_before), "not_after": _iso(self.not_after),
            "ttl_s": round(self.not_after - self.not_before),
            "key": pub.curve.name if hasattr(pub, "curve") else type(pub).__name__,
            "sig_alg": leaf.signature_algorithm_oid._name, "issuer": leaf.issuer.rfc4514_string(),
            "chain_len": len(self.chain), "x5t_s256": self.x5t,
            "bundle_authorities": sorted(a.fingerprint(hashes.SHA256()).hex()[:16] for a in self.bundle),
        }


def _iso(ts: float) -> str:
    from .events import iso
    return iso(ts)
