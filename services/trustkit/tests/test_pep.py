"""PEP → PDP: chỉ Allow khi OPA trả đúng {allow: true (bool), policy_version}; mọi lỗi khác → Deny (AT-09)."""
import asyncio
import json
import os
import socket
import ssl
import tempfile
import threading
import time

import httpx
import pytest
from pki import ORDER, PAYMENT, Authority
from starlette.applications import Starlette
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from trustkit import server
from trustkit.pep import PDP
from trustkit.servers import ServerTLS
from trustkit.source import StaticSource

INPUT = {"caller_spiffe_id": ORDER, "resource": {"service": "payment-svc", "type": "payments"}, "action": "create"}


def run(c):
    return asyncio.run(c)


def mock_pdp(handler) -> PDP:
    p = PDP("https://opa.test/")
    p._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return p


def reply(status=200, body=None, raw=None):
    def h(request):
        assert request.method == "POST" and request.url.path == "/"
        assert json.loads(request.content) == INPUT  # input gửi nguyên văn, không bọc {"input":…}
        if raw is not None:
            return httpx.Response(status, content=raw)
        return httpx.Response(status, json=body)
    return h


def test_allow():
    d = run(mock_pdp(reply(body={"allow": True, "reason": "ok", "policy_version": "1.0.0", "rule": "P4"})).decide(INPUT))
    assert d.allow and d.reason == "ok" and d.policy_version == "1.0.0" and d.rule == "P4"


def test_deny_passes_reason_and_version():
    d = run(mock_pdp(reply(body={"allow": False, "reason": "caller_not_permitted", "policy_version": "1.0.0",
                                 "rule": None})).decide(INPUT))
    assert not d.allow and d.reason == "caller_not_permitted" and d.policy_version == "1.0.0"


def test_granted_scopes():
    d = run(mock_pdp(reply(body={"allow": True, "reason": "ok", "policy_version": "1", "granted_scopes": ["a"]}))
            .decide(INPUT))
    assert d.granted_scopes == ("a",)


@pytest.mark.parametrize("body,reason", [
    ({"allow": "true", "reason": "ok", "policy_version": "1"}, "pdp_malformed"),      # chuỗi, không phải bool
    ({"allow": 1, "reason": "ok", "policy_version": "1"}, "pdp_malformed"),
    ({"allow": True, "reason": "ok"}, "pdp_malformed"),                               # thiếu policy_version
    ({"allow": True, "reason": "ok", "policy_version": ""}, "pdp_malformed"),
    ({"allow": True, "policy_version": "1"}, "pdp_malformed"),
    ({"result": {"allow": True}}, "pdp_malformed"),                                    # dạng /v1/data bọc result
    ([True], "pdp_malformed"),
    ({"allow": True, "reason": "ok", "policy_version": "1", "granted_scopes": "x"}, "pdp_malformed"),
])
def test_malformed_is_deny(body, reason):
    d = run(mock_pdp(reply(body=body)).decide(INPUT))
    assert not d.allow and d.reason == reason and d.policy_version is None


def test_not_json_is_deny():
    d = run(mock_pdp(reply(raw=b"<html>allow</html>")).decide(INPUT))
    assert not d.allow and d.reason == "pdp_malformed"


@pytest.mark.parametrize("status,reason", [(404, "pdp_no_decision"), (500, "pdp_http_500"), (401, "pdp_http_401"),
                                           (503, "pdp_http_503")])
def test_http_errors_are_deny(status, reason):
    d = run(mock_pdp(reply(status=status, body={"allow": True, "reason": "ok", "policy_version": "1"})).decide(INPUT))
    assert not d.allow and d.reason == reason


def test_timeout_is_deny():
    def h(request):
        raise httpx.ReadTimeout("slow", request=request)
    d = run(mock_pdp(h).decide(INPUT))
    assert not d.allow and d.reason == "pdp_timeout"


def test_connection_refused_is_deny():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    d = run(PDP(f"https://127.0.0.1:{port}/", verify=ssl.create_default_context(), timeout=0.5).decide(INPUT))
    assert not d.allow and d.reason == "pdp_unavailable"


def test_unexpected_exception_is_deny():
    def h(request):
        raise RuntimeError("boom")
    d = run(mock_pdp(h).decide(INPUT))
    assert not d.allow and d.reason == "pdp_error"


# --------------------------------------------------------------------- TLS thật: PDP giả trong cụm
def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _opa(authority: Authority, dns: list[str], slow: float = 0.0):
    chain, key = authority.server_cert(dns)
    d = tempfile.mkdtemp()
    with open(os.path.join(d, "c.pem"), "wb") as f:
        f.write(chain)
    with open(os.path.join(d, "k.pem"), "wb") as f:
        f.write(key)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(os.path.join(d, "c.pem"), os.path.join(d, "k.pem"))

    async def main(request):
        if slow:
            await asyncio.sleep(slow)
        return JSONResponse({"allow": True, "reason": "ok", "policy_version": "1"})

    port = _free_port()
    started = threading.Event()
    threading.Thread(target=server.run, args=([(Starlette(routes=[Route("/", main, methods=["POST"])]), port, ctx)],),
                     kwargs={"on_started": started.set}, daemon=True).start()
    assert started.wait(10)
    return port


def test_real_pdp_with_pki_int_cert_is_trusted(ca):
    port = _opa(ca, ["localhost"])
    tls = ServerTLS(StaticSource(ca.svid(PAYMENT)))
    d = run(PDP(f"https://localhost:{port}/", tls=tls).decide(INPUT))
    assert d.allow, d


def test_fake_pdp_other_ca_is_rejected(ca):
    rogue = Authority(label="rogue-opa")
    port = _opa(rogue, ["localhost"])
    tls = ServerTLS(StaticSource(ca.svid(PAYMENT)))
    d = run(PDP(f"https://localhost:{port}/", tls=tls).decide(INPUT))
    assert not d.allow and d.reason == "pdp_tls_untrusted", d


def test_pdp_hostname_mismatch_is_rejected(ca):
    port = _opa(ca, ["vault.security.svc"])  # đúng CA (pki_int) nhưng chứng chỉ của server khác
    tls = ServerTLS(StaticSource(ca.svid(PAYMENT)))
    d = run(PDP(f"https://localhost:{port}/", tls=tls).decide(INPUT))
    assert not d.allow and d.reason == "pdp_tls_untrusted", d


def test_slow_pdp_times_out_fail_closed(ca):
    port = _opa(ca, ["localhost"], slow=2.0)
    tls = ServerTLS(StaticSource(ca.svid(PAYMENT)))
    t0 = time.perf_counter()
    d = run(PDP(f"https://localhost:{port}/", tls=tls, timeout=0.5).decide(INPUT))
    assert not d.allow and d.reason == "pdp_timeout" and time.perf_counter() - t0 < 1.5
