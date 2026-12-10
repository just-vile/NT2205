"""Khung chung cho order/payment/report-svc và gateway (Starlette/FastAPI).

  * đọc registry, lấy SVID qua Workload API, KHÔNG mở cổng trước khi có SVID (AT-05) và thoát nếu SVID
    nhận được không phải SPIFFE ID của chính service trong registry (fail-closed);
  * cổng 8080 (HTTP): /healthz, /svid, /chain.pem, /bundle.pem (chỉ dữ liệu công khai) — dùng cho probe
    của Kubernetes/Knative và scripts/gd2.sh; payment-svc còn nhận request nghiệp vụ đã ký ở đây (Knative);
  * cổng 8443 (mTLS): listener với ServerContexts (allowed_callers của service, exact ID);
  * `authenticate()`: quyết định xác thực cho một request + sự kiện `authn` (D3).
"""
from __future__ import annotations

import os
import sys
import time
from dataclasses import dataclass

from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse

from . import events, httpsig
from .registry import Registry
from .source import WorkloadAPISource
from .spiffeid import IdentityError
from .tls import ClientContexts, ServerContexts

MTLS_PORT = int(os.environ.get("MTLS_PORT", "8443"))
HTTP_PORT = int(os.environ.get("HTTP_PORT", "8080"))


@dataclass(frozen=True)
class Auth:
    caller: str
    method: str          # mtls | httpsig | mtls+httpsig
    transport_peer: str | None
    svid_serial: str | None
    signature: httpsig.Caller | None


class Unauthenticated(Exception):
    def __init__(self, reason: str, detail: str = ""):
        super().__init__(reason)
        self.reason, self.detail = reason, detail


def trace_id(request: Request) -> str | None:
    tp = request.headers.get("traceparent", "")
    parts = tp.split("-")
    return parts[1] if len(parts) == 4 and len(parts[1]) == 32 else None


class Runtime:
    def __init__(self, name: str, registry: Registry | None = None, source=None):
        self.name = name
        self.registry = registry or Registry.load()
        self.me = self.registry.services[name]
        self.source = source or WorkloadAPISource()
        self.listening = False
        self.contexts = ClientContexts(self.source)
        self._verifier: httpsig.Verifier | None = None

    # ---- khởi động
    def start(self, timeout: float | None = None) -> None:
        self.source.start()
        svid = self.source.wait(timeout)
        if str(svid.spiffe_id) != self.me.spiffe_id:
            events.emit("identity_mismatch", got=str(svid.spiffe_id), expected=self.me.spiffe_id)
            sys.exit(3)
        events.emit("identity_ok", spiffe_id=self.me.spiffe_id, serial=svid.serial,
                    registry_version=self.registry.version)

    def server_contexts(self) -> ServerContexts:
        return ServerContexts(self.source, self.registry.callers_policy(self.name))

    @property
    def verifier(self) -> httpsig.Verifier:
        if self._verifier is None:
            self._verifier = httpsig.Verifier(
                self_id=self.me.spiffe_id, logical_base=self.me.logical_uri,
                policy=self.registry.callers_policy(self.name), source=self.source,
                jwt_issuer=self.registry.jwt_issuer)
        return self._verifier

    # ---- xác thực một request
    async def authenticate(self, request: Request, *, require_signature: bool, require_mtls: bool = False,
                           verify_signature: bool = True) -> Auth:
        """require_signature: chữ ký RFC 9421 bắt buộc (đường qua proxy). verify_signature=False: service chỉ
        xác thực transport và để chữ ký đi qua nguyên vẹn (gateway — chữ ký dành cho bên nhận cuối)."""
        peer = getattr(request.state, "spiffe_peer", None)
        tid = trace_id(request)
        base = dict(path=request.url.path, method=request.method, trace_id=tid,
                    transport_peer=peer.spiffe_id if peer else None,
                    transport_serial=peer.serial if peer else None,
                    listener="mtls" if getattr(request.state, "tls", False) else "http")
        try:
            if require_mtls and peer is None:
                raise Unauthenticated("mtls_required", "business endpoint only on the mTLS listener")
            sig = None
            has_sig = "signature" in request.headers or "signature-input" in request.headers
            if require_signature or peer is None or (verify_signature and has_sig):
                body = await request.body()
                raw = request.scope.get("raw_path") or request.url.path.encode()
                qs = request.scope.get("query_string") or b""
                path_qs = raw.decode("latin-1") + ("?" + qs.decode("latin-1") if qs else "")
                headers = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in request.headers.raw]
                try:
                    sig = self.verifier.verify(request.method, path_qs, headers, body)
                except IdentityError as e:
                    raise Unauthenticated(e.code, e.detail) from None
                if peer is not None and peer.spiffe_id != sig.spiffe_id:
                    raise Unauthenticated("signer_transport_mismatch",
                                          f"signer={sig.spiffe_id} transport={peer.spiffe_id}")
            caller = sig.spiffe_id if sig else peer.spiffe_id
            method = "mtls+httpsig" if (sig and peer) else "httpsig" if sig else "mtls"
            auth = Auth(caller, method, peer.spiffe_id if peer else None, peer.serial if peer else None, sig)
            events.emit("authn", layer="request", role="server", decision="allow", reason="ok", caller=caller,
                        authn=method, signer_serial=sig.serial if sig else None,
                        signature_created=sig.created if sig else None, **base)
            return auth
        except Unauthenticated as e:
            events.emit("authn", layer="httpsig" if e.reason != "mtls_required" else "transport", role="server",
                        decision="deny", reason=e.reason, detail=e.detail[:200], **base)
            raise

    # ---- endpoint công khai trên cổng HTTP
    def health_routes(self):
        from starlette.routing import Route

        async def healthz(request):
            ok = self.source.ready and self.listening
            return JSONResponse({"ready": ok}, status_code=200 if ok else 503)

        async def svid(request):
            s = self.source.current()
            d = s.describe()
            return JSONResponse({"service": self.name, **events.META, **d, "expected_spiffe_id": self.me.spiffe_id,
                                 "id_match": d["spiffe_id"] == self.me.spiffe_id,
                                 "rotations": getattr(self.source, "rotations", 0), "generation": s.generation})

        async def chain(request):
            return PlainTextResponse(self.source.current().chain_pem, media_type="application/x-pem-file")

        async def bundle(request):
            return PlainTextResponse(self.source.current().bundle_pem, media_type="application/x-pem-file")

        return [Route("/healthz", healthz), Route("/svid", svid), Route("/chain.pem", chain),
                Route("/bundle.pem", bundle)]


def unauthenticated_response(e: Unauthenticated) -> JSONResponse:
    return JSONResponse({"error": "unauthenticated", "reason": e.reason}, status_code=401)


def now_iso() -> str:
    return events.iso(time.time())
