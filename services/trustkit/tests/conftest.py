import socket
import ssl
import threading

import pytest

from pki import GATEWAY, ORDER, PAYMENT, REPORT, Authority  # noqa: F401
from trustkit.source import StaticSource
from trustkit.spiffeid import PeerPolicy
from trustkit.tls import ClientContexts, ServerContexts


@pytest.fixture(scope="session")
def ca():
    return Authority()


class TlsServer:
    """Server TLS chặn, mỗi kết nối một thread: đọc một dòng, trả về 'peer=<id> serial=<server serial>'."""

    def __init__(self, contexts: ServerContexts):
        self.contexts = contexts
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.addr = self.sock.getsockname()
        self.errors: list[Exception] = []
        self.stop = False
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while not self.stop:
            try:
                raw, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(raw,), daemon=True).start()

    def _handle(self, raw):
        try:
            with self.contexts.base.wrap_socket(raw, server_side=True) as s:
                s.recv(100)
                p = s.spiffe_peer
                s.sendall(f"peer={p.spiffe_id} serial={s.context._tk_serial} v={s.version()}\n".encode())
        except Exception as e:
            self.errors.append(e)

    def close(self):
        self.stop = True
        self.sock.close()


def connect(ctx: ssl.SSLContext, addr, sni: str | None = "payment-svc-mtls.shop.svc") -> str:
    """Trả về phản hồi của server; ném lỗi nếu handshake / đọc thất bại."""
    raw = socket.create_connection(addr, timeout=5)
    with ctx.wrap_socket(raw, server_hostname=sni) as s:
        s.sendall(b"hi\n")
        data = s.recv(200)
        if not data:
            raise ConnectionError("server closed connection without response")
        return data.decode().strip()


@pytest.fixture
def server_factory():
    made = []

    def make(svid, allowed, events=None):
        src = StaticSource(svid)
        ctxs = ServerContexts(src, PeerPolicy("nt2205.lab", allowed), log_allow=True,
                              on_event=(events.append if events is not None else None))
        srv = TlsServer(ctxs)
        made.append(srv)
        return srv, src

    yield make
    for s in made:
        s.close()


def client_ctx(svid, expected, events=None):
    return ClientContexts(StaticSource(svid), log_allow=True,
                          on_event=(events.append if events is not None else None)).for_peers(expected)
