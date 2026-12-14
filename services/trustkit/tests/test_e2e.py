"""Đầu-cuối trên 127.0.0.1: uvicorn (listener mTLS + HTTP) ↔ httpx qua trustkit.client, như payment-svc thật."""
import asyncio
import datetime as dt
import json
import socket
import ssl
import threading
import time

import httpx
import pytest
from pki import GATEWAY, ORDER, PAYMENT, REPORT
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from trustkit import server
from trustkit.client import Caller, Route as Dest
from trustkit.registry import Registry
from trustkit.service import Runtime, Unauthenticated, unauthenticated_response
from trustkit.source import StaticSource

REG = {"version": 1, "trust_domain": "nt2205.lab", "services": {
    "order-svc": {"spiffe_id": ORDER, "namespace": "shop", "allowed_callers": ["gateway"]},
    "payment-svc": {"spiffe_id": PAYMENT, "namespace": "shop", "allowed_callers": ["order-svc"],
                    "logical_uri": "https://payment-svc.shop.svc"},
    "report-svc": {"spiffe_id": REPORT, "namespace": "shop", "allowed_callers": ["gateway"]},
    "gateway": {"spiffe_id": GATEWAY, "namespace": "edge", "allowed_callers": ["order-svc"]}}}


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def payment(ca):
    src = StaticSource(ca.svid(PAYMENT), jwt_key=ca.jwt_key)
    rt = Runtime("payment-svc", registry=Registry(REG), source=src)

    async def create(request):
        tls = bool(getattr(request.state, "tls", False))
        try:
            auth = await rt.authenticate(request, require_signature=not tls)
        except Unauthenticated as e:
            return unauthenticated_response(e)
        return JSONResponse({"caller": auth.caller, "authn": auth.method, "x_user": request.headers.get("x-user"),
                             "server_serial": src.current().serial}, status_code=201)

    async def passthrough(request):  # như gateway: chỉ xác thực transport, chữ ký dành cho bên nhận cuối
        try:
            auth = await rt.authenticate(request, require_signature=False, require_mtls=True, verify_signature=False)
        except Unauthenticated as e:
            return unauthenticated_response(e)
        return JSONResponse({"caller": auth.caller, "authn": auth.method,
                             "signature_forwarded": "signature" in request.headers})

    app = Starlette(routes=[Route("/payments", create, methods=["POST"]), Route("/fwd", passthrough, methods=["POST"])])
    ctxs = rt.server_contexts()
    tp, hp = _free_port(), _free_port()
    started = threading.Event()
    threading.Thread(target=server.run, args=([(app, tp, ctxs.base), (app, hp, None)],),
                     kwargs={"on_started": started.set}, daemon=True).start()
    assert started.wait(10)
    return {"src": src, "tls": f"https://127.0.0.1:{tp}", "http": f"http://127.0.0.1:{hp}", "ctxs": ctxs}


def _dest(base):
    return Dest("p", base, PAYMENT, "https://payment-svc.shop.svc", PAYMENT)


def test_direct_mtls_with_signature(ca, payment):
    order = StaticSource(ca.svid(ORDER), jwt_key=ca.jwt_key)

    async def go():
        r = await Caller(order).request(_dest(payment["tls"]), "POST", "/payments", json={"a": 1},
                                        headers={"x-user": "alice"})
        return r.status_code, r.json()

    code, body = asyncio.run(go())
    assert code == 201 and body == {"caller": ORDER, "authn": "mtls+httpsig", "x_user": "alice",
                                    "server_serial": payment["src"].current().serial}


def test_proxy_path_signature_only(ca, payment):
    """Listener HTTP = như sau Kourier/queue-proxy: chỉ chữ ký RFC 9421 chứng minh danh tính."""
    order = StaticSource(ca.svid(ORDER), jwt_key=ca.jwt_key)
    h, body = Caller(order).build(_dest(payment["tls"]), "POST", "/payments", json={"a": 1},
                                  headers={"x-user": "alice"})
    r = httpx.post(payment["http"] + "/payments", headers=h, content=body)
    assert r.status_code == 201 and r.json()["authn"] == "httpsig"
    r2 = httpx.post(payment["http"] + "/payments", headers=h, content=body)
    assert r2.status_code == 401 and r2.json()["reason"] == "nonce_replay"
    r3 = httpx.post(payment["http"] + "/payments", json={"a": 1})
    assert r3.status_code == 401 and r3.json()["reason"] == "signature_missing"


def test_report_svc_cannot_connect(ca, payment):
    rep = StaticSource(ca.svid(REPORT), jwt_key=ca.jwt_key)

    async def go():
        await Caller(rep).request(_dest(payment["tls"]), "POST", "/payments", json={})

    with pytest.raises((httpx.ReadError, httpx.RemoteProtocolError, httpx.ConnectError)):
        asyncio.run(go())


def test_signer_must_match_transport_peer(ca, payment):
    """Qua mTLS bằng SVID order-svc nhưng gắn chữ ký của gateway → từ chối (không trộn danh tính)."""
    order = StaticSource(ca.svid(ORDER), jwt_key=ca.jwt_key)
    gw = StaticSource(ca.svid(GATEWAY), jwt_key=ca.jwt_key)
    h, body = Caller(gw).build(_dest(payment["tls"]), "POST", "/payments", json={"a": 1})
    ctx = Caller(order).contexts.for_peers(PAYMENT)
    r = httpx.post(payment["tls"] + "/payments", headers=h, content=body, verify=ctx)
    assert r.status_code == 401 and r.json()["reason"] == "spiffe_id_not_allowed"  # gateway không phải caller


def test_rotation_both_sides(ca, payment):
    order = StaticSource(ca.svid(ORDER), jwt_key=ca.jwt_key)
    caller = Caller(order)

    async def go():
        r1 = await caller.request(_dest(payment["tls"]), "POST", "/payments", json={})
        payment["src"].set(ca.svid(PAYMENT))       # server xoay SVID
        order.set(ca.svid(ORDER))                  # client xoay SVID
        r2 = await caller.request(_dest(payment["tls"]), "POST", "/payments", json={})
        return r1, r2

    r1, r2 = asyncio.run(go())
    assert r1.status_code == r2.status_code == 201
    assert r1.json()["server_serial"] != r2.json()["server_serial"]
    from trustkit.client import peer_of
    assert peer_of(r2).serial == payment["src"].current().serial  # kết nối mới dùng SVID mới của server


def test_keepalive_after_peer_cert_expiry(ca, payment):
    """Kết nối đã mở bằng chứng chỉ sắp hết hạn: request sau notAfter bị 401 dù TLS còn sống."""
    now = dt.datetime.now(dt.timezone.utc)
    short = StaticSource(ca.svid(ORDER, not_after=now + dt.timedelta(seconds=3)), jwt_key=ca.jwt_key)
    ctx = Caller(short).contexts.for_peers(PAYMENT)
    with httpx.Client(verify=ctx) as c:
        assert c.post(payment["tls"] + "/payments", json={}).status_code == 201
        time.sleep(3.5)
        r = c.post(payment["tls"] + "/payments", json={})
        assert r.status_code == 401 and r.json()["reason"] == "peer_cert_expired"


def test_proxy_does_not_verify_end_to_end_signature(ca, payment):
    """Gateway nhận request đã ký cho payment-svc (audience khác): chỉ kiểm mTLS, chữ ký đi qua nguyên vẹn."""
    order = StaticSource(ca.svid(ORDER), jwt_key=ca.jwt_key)
    c = Caller(order)
    h, body = c.build(Dest("p", payment["tls"], PAYMENT, "https://payment-svc.shop.svc", PAYMENT), "POST", "/payments",
                      json={"a": 1})
    r = httpx.post(payment["tls"] + "/fwd", headers=h, content=body, verify=c.contexts.for_peers(PAYMENT))
    assert r.status_code == 200 and r.json() == {"caller": ORDER, "authn": "mtls", "signature_forwarded": True}
    r2 = httpx.post(payment["http"] + "/fwd", headers=h, content=body)
    assert r2.status_code == 401 and r2.json()["reason"] == "mtls_required"


def test_wake_then_retry_when_no_endpoint(ca, payment):
    """Đường mTLS trực tiếp tới Knative khi 0 pod: kết nối thất bại → gọi wake_url → thử lại kết nối mới → 201.
    Mô phỏng: cổng đích chỉ bắt đầu nghe (chuyển tiếp TCP tới listener mTLS thật) sau khi wake_url được gọi."""
    import http.server
    from urllib.parse import urlsplit
    tls_port = urlsplit(payment["tls"]).port
    target = _free_port()

    def pipe(a, b):
        try:
            while (d := a.recv(65536)):
                b.sendall(d)
        except OSError:
            pass
        finally:
            for s in (a, b):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def forward():
        ls = socket.socket()
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.bind(("127.0.0.1", target))
        ls.listen(8)
        while True:
            c, _ = ls.accept()
            u = socket.create_connection(("127.0.0.1", tls_port))
            threading.Thread(target=pipe, args=(c, u), daemon=True).start()
            threading.Thread(target=pipe, args=(u, c), daemon=True).start()

    woken = []

    class Wake(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if not woken:
                woken.append(1)
                threading.Thread(target=forward, daemon=True).start()
                time.sleep(0.2)
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass

    ws = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Wake)
    threading.Thread(target=ws.serve_forever, daemon=True).start()
    order = StaticSource(ca.svid(ORDER), jwt_key=ca.jwt_key)
    dest = Dest("p", f"https://127.0.0.1:{target}", PAYMENT, "https://payment-svc.shop.svc", PAYMENT,
                wake_url=f"http://127.0.0.1:{ws.server_address[1]}/healthz", connect_timeout=1)

    async def go():
        return await Caller(order).request(dest, "POST", "/payments", json={"a": 1})

    r = asyncio.run(go())
    ws.shutdown()
    assert woken and r.status_code == 201 and r.json()["authn"] == "mtls+httpsig"
