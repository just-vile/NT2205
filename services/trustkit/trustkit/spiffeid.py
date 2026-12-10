"""SPIFFE ID: phân tích cú pháp, lấy từ X.509-SVID, so khớp chính xác (CR-02).

Quy tắc theo SPIFFE ID spec + X.509-SVID spec:
  * scheme `spiffe`, trust domain chỉ gồm [a-z0-9._-], path gồm các segment [A-Za-z0-9._-],
    không có segment rỗng / "." / "..", không có query, fragment, port, userinfo; tối đa 2048 byte.
  * Leaf X.509-SVID có ĐÚNG MỘT URI SAN, `CA:FALSE`, keyUsage có digitalSignature và không có
    keyCertSign / cRLSign.
  * Quyết định tin cậy = trust domain khớp VÀ SPIFFE ID nằm trong tập cho phép (so sánh chuỗi chính xác,
    không prefix, không wildcard). "Bất kỳ SVID hợp lệ nào của nt2205.lab" không bao giờ đủ.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable

from cryptography import x509

_TD_RE = re.compile(r"^[a-z0-9._-]+$")
_SEG_RE = re.compile(r"^[A-Za-z0-9._-]+$")
MAX_LEN = 2048


class IdentityError(Exception):
    """Từ chối danh tính. `code` là mã lý do ổn định (ghi vào log D3), `detail` để người đọc."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class SpiffeID:
    trust_domain: str
    path: str  # "" cho ID của trust domain, nếu không bắt đầu bằng "/"

    def __str__(self) -> str:
        return f"spiffe://{self.trust_domain}{self.path}"


def parse(value: str) -> SpiffeID:
    if not isinstance(value, str) or not value:
        raise IdentityError("spiffe_id_invalid", "empty")
    if len(value.encode()) > MAX_LEN:
        raise IdentityError("spiffe_id_invalid", "longer than 2048 bytes")
    if not value.startswith("spiffe://"):
        raise IdentityError("spiffe_id_invalid", f"scheme is not spiffe: {value[:64]!r}")
    if any(c in value for c in "?#"):
        raise IdentityError("spiffe_id_invalid", "query/fragment not allowed")
    rest = value[len("spiffe://"):]
    td, sep, path = rest.partition("/")
    if not td or not _TD_RE.match(td):
        raise IdentityError("spiffe_id_invalid", f"bad trust domain {td[:64]!r}")
    if sep:
        segs = path.split("/")
        for s in segs:
            if not s or s in (".", "..") or not _SEG_RE.match(s):
                raise IdentityError("spiffe_id_invalid", f"bad path segment {s[:64]!r}")
        return SpiffeID(td, "/" + path)
    return SpiffeID(td, "")


def from_certificate(cert: x509.Certificate) -> SpiffeID:
    """SPIFFE ID của một leaf X.509-SVID (đúng một URI SAN, là ID workload chứ không phải ID trust domain)."""
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        raise IdentityError("uri_san_count", "no subjectAltName") from None
    uris = san.get_values_for_type(x509.UniformResourceIdentifier)
    if len(uris) != 1:
        raise IdentityError("uri_san_count", f"{len(uris)} URI SAN (X.509-SVID requires exactly 1)")
    sid = parse(uris[0])
    if not sid.path:
        raise IdentityError("spiffe_id_invalid", "trust-domain ID is not a workload ID")
    return sid


def check_leaf_profile(cert: x509.Certificate) -> None:
    """Ràng buộc leaf X.509-SVID: không phải CA, dùng để ký (digitalSignature), không ký chứng chỉ/CRL."""
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        if bc.ca:
            raise IdentityError("leaf_profile", "leaf has CA:TRUE")
    except x509.ExtensionNotFound:
        pass  # leaf không bắt buộc có basicConstraints; nếu có thì phải CA:FALSE
    try:
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        raise IdentityError("leaf_profile", "no keyUsage") from None
    if not ku.digital_signature:
        raise IdentityError("leaf_profile", "keyUsage lacks digitalSignature")
    if ku.key_cert_sign or ku.crl_sign:
        raise IdentityError("leaf_profile", "leaf may sign certificates/CRLs")


class PeerPolicy:
    """Tập SPIFFE ID được chấp nhận ở một điểm kiểm tra (một route phía client, một listener phía server)."""

    def __init__(self, trust_domain: str, allowed: Iterable[str], name: str = ""):
        self.trust_domain = parse(f"spiffe://{trust_domain}").trust_domain
        self.allowed = frozenset(str(parse(a)) for a in allowed)
        for a in self.allowed:
            if parse(a).trust_domain != self.trust_domain:
                raise ValueError(f"{a} is outside trust domain {self.trust_domain}")
        self.name = name

    def check(self, sid: SpiffeID) -> None:
        if sid.trust_domain != self.trust_domain:
            raise IdentityError("trust_domain_mismatch",
                                f"{sid} not in trust domain {self.trust_domain}")
        if str(sid) not in self.allowed:
            raise IdentityError("spiffe_id_not_allowed",
                                f"{sid} not in {sorted(self.allowed)}")

    def __repr__(self) -> str:
        return f"PeerPolicy({self.name or ''}: {sorted(self.allowed)})"
