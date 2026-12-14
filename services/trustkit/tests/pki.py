"""PKI giả lập cho test, cùng hình dạng với chuỗi thật (docs/GD2 §5):

  Root CA P-384 (CA:TRUE)  →  "Vault" Intermediate P-256 (pathlen:1, nameConstraints permitted URI:nt2205.lab)
  →  "SPIRE" CA P-256 (pathlen:0, URI SAN spiffe://nt2205.lab)  →  X.509-SVID P-256 (CA:FALSE, đúng 1 URI SAN)

Khóa sinh mới mỗi lần chạy, không có khóa nào trong repo.
"""
from __future__ import annotations

import datetime as dt

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from trustkit.spiffeid import parse
from trustkit.svid import Svid

TD = "nt2205.lab"
ORDER = "spiffe://nt2205.lab/ns/shop/sa/order-svc"
PAYMENT = "spiffe://nt2205.lab/ns/shop/sa/payment-svc"
REPORT = "spiffe://nt2205.lab/ns/shop/sa/report-svc"
GATEWAY = "spiffe://nt2205.lab/ns/edge/sa/gateway"
STS = "spiffe://nt2205.lab/ns/security/sa/sts"


def _now():
    return dt.datetime.now(dt.timezone.utc)


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "nt2205-test"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _ca(subject, issuer_name, pub, issuer_key, issuer_pub, *, pathlen, nc=None, uri=None, days=1, sha=hashes.SHA256):
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer_name).public_key(pub)
         .serial_number(x509.random_serial_number())
         .not_valid_before(_now() - dt.timedelta(minutes=5)).not_valid_after(_now() + dt.timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=True, path_length=pathlen), critical=True)
         .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_pub), critical=False))
    if nc:
        b = b.add_extension(x509.NameConstraints([x509.UniformResourceIdentifier(nc)], None), critical=True)
    if uri:
        b = b.add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(uri)]), critical=False)
    return b.sign(issuer_key, sha())


class Authority:
    """Một cây CA. `nc=None` → Intermediate không có name constraints (để thử lớp kiểm trust domain của trustkit)."""

    def __init__(self, td: str = TD, nc: str | None = TD, label: str = "test"):
        self.td = td
        self.root_key = ec.generate_private_key(ec.SECP384R1())
        rn = _name(f"{label} root")
        self.root = _ca(rn, rn, self.root_key.public_key(), self.root_key, self.root_key.public_key(),
                        pathlen=None, days=30, sha=hashes.SHA384)
        self.int_key = ec.generate_private_key(ec.SECP256R1())
        self.inter = _ca(_name(f"{label} vault int"), rn, self.int_key.public_key(), self.root_key,
                         self.root_key.public_key(), pathlen=1, nc=nc, days=10, sha=hashes.SHA384)
        self.ca_key = ec.generate_private_key(ec.SECP256R1())
        self.ca = _ca(x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
                                 x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SPIFFE")]),
                      self.inter.subject, self.ca_key.public_key(), self.int_key, self.int_key.public_key(),
                      pathlen=0, uri=f"spiffe://{td}", days=1)
        self.jwt_key = ec.generate_private_key(ec.SECP256R1())

    def leaf(self, spiffe_id: str | list[str], *, not_before=None, not_after=None, ca_flag=False,
             key=None, ku_sign=True) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
        key = key or ec.generate_private_key(ec.SECP256R1())
        ids = [spiffe_id] if isinstance(spiffe_id, str) else spiffe_id
        nb = not_before or _now() - dt.timedelta(seconds=10)
        na = not_after or _now() + dt.timedelta(hours=1)
        b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
                                                               x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SPIRE")]))
             .issuer_name(self.ca.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(nb).not_valid_after(na)
             .add_extension(x509.BasicConstraints(ca=ca_flag, path_length=None), critical=True)
             .add_extension(x509.KeyUsage(ku_sign, False, True, True, False, False, False, False, False), critical=True)
             .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]),
                            critical=False)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.ca_key.public_key()), critical=False)
             .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(i) for i in ids]),
                            critical=False))
        return b.sign(self.ca_key, hashes.SHA256()), key

    def server_cert(self, dns: list[str], *, ip: str | None = "127.0.0.1"):
        """Chứng chỉ server DNS do "Vault" Intermediate (pki_int) ký trực tiếp — như Vault/OPA/Keycloak thật.
        Trả (chain PEM leaf+intermediate, key PEM)."""
        import ipaddress
        from cryptography.hazmat.primitives import serialization as ser
        key = ec.generate_private_key(ec.SECP256R1())
        san = [x509.DNSName(d) for d in dns] + ([x509.IPAddress(ipaddress.ip_address(ip))] if ip else [])
        cert = (x509.CertificateBuilder().subject_name(_name(dns[0])).issuer_name(self.inter.subject)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(_now() - dt.timedelta(minutes=1)).not_valid_after(_now() + dt.timedelta(days=1))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.KeyUsage(True, False, True, False, False, False, False, False, False), critical=True)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.int_key.public_key()),
                               critical=False)
                .add_extension(x509.SubjectAlternativeName(san), critical=False)
                .sign(self.int_key, hashes.SHA256()))
        chain = b"".join(c.public_bytes(ser.Encoding.PEM) for c in (cert, self.inter))
        kpem = key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())
        return chain, kpem

    def svid(self, spiffe_id: str, *, bundle=None, **kw) -> Svid:
        cert, key = self.leaf(spiffe_id, **kw)
        return Svid(spiffe_id=parse(spiffe_id), chain=(cert, self.ca, self.inter), key=key,
                    bundle=tuple(bundle or (self.root,)))


def self_signed_svid(spiffe_id: str, bundle) -> Svid:
    """CA tự dựng (không thuộc bundle) ký chứng chỉ đúng định dạng SPIFFE ID — AT-03."""
    rogue = Authority(td=parse(spiffe_id).trust_domain, nc=None, label="rogue")
    cert, key = rogue.leaf(spiffe_id)
    return Svid(spiffe_id=parse(spiffe_id), chain=(cert, rogue.ca, rogue.inter), key=key, bundle=tuple(bundle))
