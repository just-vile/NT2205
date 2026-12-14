"""Track C: mTLS TLS 1.3 + exact SPIFFE ID + tự nạp lại SVID, trên socket thật (127.0.0.1)."""
import datetime as dt
import socket
import ssl

import pytest
from conftest import client_ctx, connect
from pki import GATEWAY, ORDER, PAYMENT, REPORT, Authority, self_signed_svid

from trustkit.source import StaticSource
from trustkit.spiffeid import PeerPolicy
from trustkit.svid import Svid
from trustkit.tls import ClientContexts, SpiffePeerError, make_context


def _deny(events, role, n=1, wait_s=2.0):
    """Sự kiện từ chối do luồng server ghi — có thể đến SAU khi client đã thấy handshake lỗi: chờ tối đa wait_s
    cho tới khi có ít nhất n sự kiện."""
    import time
    end = time.monotonic() + wait_s
    while True:
        out = [e for e in events if e["decision"] == "deny" and e["role"] == role]
        if len(out) >= n or time.monotonic() >= end:
            return out
        time.sleep(0.01)


def test_allowed_peer_tls13(ca, server_factory):
    ev = []
    srv, _ = server_factory(ca.svid(PAYMENT), [ORDER], ev)
    out = connect(client_ctx(ca.svid(ORDER), PAYMENT), srv.addr)
    assert out.startswith(f"peer={ORDER} ") and out.endswith("v=TLSv1.3")
    assert [e["reason"] for e in ev] == ["ok"]


def test_valid_svid_wrong_id_rejected_by_server(ca, server_factory):
    """AT-04: report-svc có SVID hợp lệ (chain đúng) nhưng không nằm trong allowed_callers của payment-svc."""
    ev = []
    srv, _ = server_factory(ca.svid(PAYMENT), [ORDER], ev)
    with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
        connect(client_ctx(ca.svid(REPORT), PAYMENT), srv.addr)
    d = _deny(ev, "server")
    assert d and d[0]["reason"] == "spiffe_id_not_allowed" and d[0]["peer_spiffe_id"] == REPORT


def test_prefix_or_similar_id_is_not_enough(ca, server_factory):
    ev = []
    srv, _ = server_factory(ca.svid(PAYMENT), [ORDER], ev)
    for evil in (ORDER + "-v2", ORDER + "/extra", "spiffe://nt2205.lab/ns/shop/sa/Order-svc"):
        with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
            connect(client_ctx(ca.svid(evil), PAYMENT), srv.addr)
    assert [e["reason"] for e in _deny(ev, "server", n=3)] == ["spiffe_id_not_allowed"] * 3


def test_client_rejects_wrong_server_id(ca, server_factory):
    """order-svc định gọi payment-svc nhưng đầu kia là report-svc (DNS/Service bị trỏ sai)."""
    ev = []
    srv, _ = server_factory(ca.svid(REPORT), [ORDER])
    with pytest.raises(SpiffePeerError) as ei:
        connect(client_ctx(ca.svid(ORDER), PAYMENT, ev), srv.addr)
    assert ei.value.code == "spiffe_id_not_allowed"
    assert _deny(ev, "client")[0]["peer_spiffe_id"] == REPORT


def test_expired_client_svid(ca, server_factory):
    """AT-05: X.509-SVID đã hết hạn (chain đúng, ID đúng) bị OpenSSL từ chối khi handshake."""
    ev = []
    srv, _ = server_factory(ca.svid(PAYMENT), [ORDER], ev)
    now = dt.datetime.now(dt.timezone.utc)
    old = ca.svid(ORDER, not_before=now - dt.timedelta(hours=2), not_after=now - dt.timedelta(minutes=1))
    with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
        connect(client_ctx(old, PAYMENT), srv.addr)
    assert _deny(ev, "server")[0]["reason"] == "cert_expired"


def test_expired_server_svid_rejected_by_client(ca, server_factory):
    now = dt.datetime.now(dt.timezone.utc)
    srv, _ = server_factory(ca.svid(PAYMENT, not_before=now - dt.timedelta(hours=2),
                                    not_after=now - dt.timedelta(seconds=30)), [ORDER])
    ev = []
    with pytest.raises(ssl.SSLCertVerificationError):
        connect(client_ctx(ca.svid(ORDER), PAYMENT, ev), srv.addr)
    assert _deny(ev, "client")[0]["reason"] == "cert_expired"


def test_self_signed_ca_with_valid_looking_id(ca, server_factory):
    """AT-03: CA tự dựng ký chứng chỉ đúng định dạng spiffe://nt2205.lab/.../order-svc."""
    ev = []
    srv, _ = server_factory(ca.svid(PAYMENT), [ORDER], ev)
    with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
        connect(client_ctx(self_signed_svid(ORDER, [ca.root]), PAYMENT), srv.addr)
    assert _deny(ev, "server")[0]["reason"] == "chain_untrusted"


def test_other_trust_domain_with_own_ca(ca, server_factory):
    """Sai trust domain: spiffe://evil.lab/... do CA của evil.lab ký — không về bundle nt2205.lab."""
    ev = []
    srv, _ = server_factory(ca.svid(PAYMENT), [ORDER], ev)
    with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
        connect(client_ctx(self_signed_svid("spiffe://evil.lab/ns/shop/sa/order-svc", [ca.root]), PAYMENT), srv.addr)
    assert _deny(ev, "server")[0]["reason"] == "chain_untrusted"


def test_other_trust_domain_signed_by_trusted_ca_blocked_by_name_constraints(ca, server_factory):
    """CA SPIRE (bị chiếm) ký ID ngoài nt2205.lab: name constraints của Intermediate chặn khi dựng path."""
    ev = []
    srv, _ = server_factory(ca.svid(PAYMENT), [ORDER], ev)
    with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
        connect(client_ctx(ca.svid("spiffe://evil.lab/ns/shop/sa/order-svc"), PAYMENT), srv.addr)
    assert _deny(ev, "server")[0]["reason"] == "name_constraints_violation"


def test_trust_domain_check_without_name_constraints(server_factory):
    """Lớp thứ hai: kể cả khi chain không có name constraints, trustkit vẫn từ chối trust domain khác."""
    loose = Authority(nc=None, label="loose")
    ev = []
    srv, _ = server_factory(loose.svid(PAYMENT), [ORDER], ev)
    with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
        connect(client_ctx(loose.svid("spiffe://evil.lab/ns/shop/sa/order-svc"), PAYMENT), srv.addr)
    assert _deny(ev, "server")[0]["reason"] == "trust_domain_mismatch"


def test_no_client_certificate(ca, server_factory):
    """AT-01: pod không có SVID (client TLS không chứng chỉ) không qua được handshake."""
    ev = []
    srv, _ = server_factory(ca.svid(PAYMENT), [ORDER], ev)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
        connect(ctx, srv.addr)
    assert _deny(ev, "server")[0]["reason"] == "no_client_certificate"


def test_tls12_rejected(ca, server_factory):
    ev = []
    srv, _ = server_factory(ca.svid(PAYMENT), [ORDER], ev)
    ctx = client_ctx(ca.svid(ORDER), PAYMENT)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2  # hạ cấp phía client
    with pytest.raises(ssl.SSLError):
        connect(ctx, srv.addr)
    assert _deny(ev, "server")[0]["reason"] == "tls_version_rejected"


def test_two_uri_sans_rejected(ca, server_factory):
    ev = []
    srv, _ = server_factory(ca.svid(PAYMENT), [ORDER], ev)
    cert, key = ca.leaf([ORDER, REPORT])
    from trustkit.spiffeid import parse
    two = Svid(parse(ORDER), (cert, ca.ca, ca.inter), key, (ca.root,))
    with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
        connect(client_ctx(two, PAYMENT), srv.addr)
    assert _deny(ev, "server")[0]["reason"] == "uri_san_count"


def test_intermediate_is_not_a_trust_anchor(ca, server_factory):
    """Bundle chỉ có CA SPIRE (không có Root): không được chấp nhận chain dừng ở CA trung gian (PARTIAL_CHAIN tắt)."""
    srv, _ = server_factory(ca.svid(PAYMENT), [ORDER])
    s = ca.svid(ORDER)
    partial = Svid(s.spiffe_id, s.chain, s.key, (ca.ca,))
    with pytest.raises(ssl.SSLCertVerificationError):
        connect(client_ctx(partial, PAYMENT), srv.addr)


@pytest.mark.parametrize("sni", ["payment-svc-mtls.shop.svc", None])
def test_server_reloads_svid_and_bundle_without_restart(ca, server_factory, sni):
    """Xoay vòng: kết nối mới thấy serial mới; đổi sang CA khác (bundle mới) cũng không cần khởi động lại.
    sni=None: client không gửi SNI (gọi bằng IP) — callback SNI vẫn được OpenSSL gọi nên vẫn đổi context."""
    s1 = ca.svid(PAYMENT)
    srv, src = server_factory(s1, [ORDER])
    out1 = connect(client_ctx(ca.svid(ORDER), PAYMENT), srv.addr, sni)
    assert f"serial={s1.serial}" in out1
    s2 = ca.svid(PAYMENT)
    src.set(s2)
    out2 = connect(client_ctx(ca.svid(ORDER), PAYMENT), srv.addr, sni)
    assert f"serial={s2.serial}" in out2 and s1.serial != s2.serial
    other = Authority(label="next")  # trust anchor mới hoàn toàn
    src.set(other.svid(PAYMENT))
    out3 = connect(client_ctx(other.svid(ORDER), PAYMENT), srv.addr, sni)
    assert out3.startswith(f"peer={ORDER} ")
    with pytest.raises((ssl.SSLError, ConnectionError, OSError)):  # client cũ (CA cũ) không còn được tin
        connect(client_ctx(ca.svid(ORDER), PAYMENT), srv.addr, sni)
    assert srv.contexts.reloads == 2


def test_client_contexts_rebuild_on_rotation(ca):
    src = StaticSource(ca.svid(ORDER))
    cc = ClientContexts(src)
    c1 = cc.for_peers(PAYMENT)
    assert cc.for_peers(PAYMENT) is c1
    src.set(ca.svid(ORDER))
    c2 = cc.for_peers(PAYMENT)
    assert c2 is not c1 and c2._tk_serial != c1._tk_serial


def test_context_settings(ca):
    ctx = make_context(ca.svid(ORDER), PeerPolicy("nt2205.lab", [PAYMENT]), server=False)
    assert ctx.minimum_version == ctx.maximum_version == ssl.TLSVersion.TLSv1_3
    assert ctx.verify_mode == ssl.CERT_REQUIRED and not ctx.check_hostname
    assert ctx.verify_flags & ssl.VERIFY_X509_STRICT
    assert len(ctx.get_ca_certs()) == 1  # chỉ Root của bundle, không có CA hệ thống
    srv = make_context(ca.svid(PAYMENT), PeerPolicy("nt2205.lab", [ORDER]), server=True)
    assert srv.verify_mode == ssl.CERT_REQUIRED and srv.options & ssl.OP_NO_TICKET


def test_gateway_policy_is_independent(ca, server_factory):
    """Gateway chỉ nhận order-svc; payment-svc chỉ nhận order-svc; report-svc không qua được cả hai."""
    ev = []
    gw, _ = server_factory(ca.svid(GATEWAY), [ORDER], ev)
    assert connect(client_ctx(ca.svid(ORDER), GATEWAY), gw.addr).startswith(f"peer={ORDER}")
    with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
        connect(client_ctx(ca.svid(REPORT), GATEWAY), gw.addr)


def test_plain_tcp_to_tls_port(ca, server_factory):
    ev = []
    srv, _ = server_factory(ca.svid(PAYMENT), [ORDER], ev)
    with socket.create_connection(srv.addr, timeout=5) as s:
        s.sendall(b"GET /payments HTTP/1.1\r\nHost: x\r\n\r\n")
        try:
            assert not s.recv(100).startswith(b"HTTP/")  # không có phản hồi HTTP nào
        except ConnectionResetError:
            pass
    import time
    time.sleep(0.2)
    assert _deny(ev, "server") and _deny(ev, "server")[0]["reason"] in ("not_tls", "tls_handshake_failed",
                                                                      "tls_version_rejected")
