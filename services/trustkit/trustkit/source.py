"""Nguồn danh tính: X.509-SVID + bundle (stream), JWT-SVID (cache tới nửa đời), khóa JWT của trust domain.

`WorkloadAPISource` nói chuyện với SPIRE Agent qua socket do SPIFFE CSI driver mount
(unix:///spiffe-workload-api/spire-agent.sock), cùng cách identity probe GĐ2 đã đo:
  * `stream_x509_contexts(retry_connect=False)` + vòng thử lại riêng 200 ms: khi pod vừa khởi động, Agent
    trả `PermissionDenied: no identity issued` cho tới khi entry tới (GĐ2 §6), lỗi này là tạm thời.
  * mỗi lần Agent đẩy SVID/bundle mới (xoay vòng ở ~1/2 TTL) → `Svid` mới (generation + 1) → báo cho
    subscriber (tls.ServerContexts dựng SSLContext mới, client dựng lại pool).
Sự kiện svid_issued / svid_rotated giữ đúng định dạng của probe GĐ2 để scripts/gd2.sh vẫn gom được D2.

`StaticSource` dùng trong pytest: cùng giao diện, SVID do test PKI cấp.
"""
from __future__ import annotations

import os
import threading
import time
from typing import Callable

import jwt as pyjwt

from . import events
from .spiffeid import SpiffeID, from_certificate, parse
from .svid import Svid


class NoIdentity(RuntimeError):
    pass


def _proc_start_epoch() -> float:
    """Thời điểm kernel tạo tiến trình (Linux), để đo pod start → SVID như GĐ2."""
    try:
        with open("/proc/self/stat") as f:
            fields = f.read().rsplit(")", 1)[1].split()
        with open("/proc/stat") as f:
            btime = next(int(line.split()[1]) for line in f if line.startswith("btime"))
        return btime + int(fields[19]) / os.sysconf("SC_CLK_TCK")
    except Exception:
        return time.time()


T_PROC = _proc_start_epoch()


class IdentitySource:
    def __init__(self) -> None:
        self._svid: Svid | None = None
        self._lock = threading.Lock()
        self._ready = threading.Event()
        self._subs: list[Callable[[Svid], None]] = []
        self._jwt_cache: dict[str, tuple[str, float, float]] = {}

    # ---- X.509
    def current(self) -> Svid:
        s = self._svid
        if s is None:
            raise NoIdentity("no X.509-SVID yet")
        return s

    def wait(self, timeout: float | None = None) -> Svid:
        if not self._ready.wait(timeout):
            raise NoIdentity(f"no X.509-SVID after {timeout}s")
        return self.current()

    @property
    def ready(self) -> bool:
        return self._ready.is_set()

    @property
    def trust_domain(self) -> str:
        return self.current().spiffe_id.trust_domain

    def subscribe(self, cb: Callable[[Svid], None]) -> None:
        self._subs.append(cb)

    def _publish(self, svid: Svid) -> None:
        with self._lock:
            self._svid = svid
        self._ready.set()
        for cb in list(self._subs):
            try:
                cb(svid)
            except Exception as e:  # một subscriber lỗi không được chặn xoay vòng ở chỗ khác
                events.emit("svid_subscriber_error", error=f"{type(e).__name__}: {e}"[:300])

    # ---- JWT
    def fetch_jwt_svid(self, audience: str) -> str:
        """JWT-SVID cho đúng một audience; dùng lại tới nửa đời (TTL 5 phút → làm mới sau ~2,5 phút)."""
        now = time.time()
        hit = self._jwt_cache.get(audience)
        if hit and now < hit[1] + (hit[2] - hit[1]) / 2:
            return hit[0]
        token = self._fetch_jwt(audience)
        c = pyjwt.decode(token, options={"verify_signature": False})
        self._jwt_cache[audience] = (token, float(c.get("iat", now)), float(c["exp"]))
        return token

    def jwt_authorities(self, refresh: bool = False) -> dict:
        raise NotImplementedError

    def _fetch_jwt(self, audience: str) -> str:
        raise NotImplementedError


class WorkloadAPISource(IdentitySource):
    def __init__(self, socket: str | None = None, retry_s: float = 0.2) -> None:
        super().__init__()
        self.socket = socket or os.environ.get("SPIFFE_ENDPOINT_SOCKET",
                                               "unix:///spiffe-workload-api/spire-agent.sock")
        self.retry_s = retry_s
        self.attempts = 0
        self.rotations = 0
        self._gen = 0
        self._client = None
        self._jwt_auth: tuple[float, dict] | None = None
        self._t_ready = time.time()

    def start(self) -> "WorkloadAPISource":
        from spiffe import WorkloadApiClient  # noqa: F401  (nạp sớm, lỗi import lộ ngay lúc khởi động)
        self._t_ready = time.time()
        events.emit("identity_start", socket=self.socket, proc_start=events.iso(T_PROC))
        threading.Thread(target=self._watch, name="svid-watch", daemon=True).start()
        return self

    def _watch(self) -> None:
        from spiffe import WorkloadApiClient
        while True:
            self.attempts += 1
            done = threading.Event()
            err: list[Exception] = []

            def on_error(e: Exception) -> None:
                err.append(e)
                done.set()

            handler = None
            try:
                client = WorkloadApiClient(socket_path=self.socket)
                handler = client.stream_x509_contexts(on_success=self._on_context, on_error=on_error,
                                                      retry_connect=False)
            except Exception as e:  # socket chưa có (CSI chưa mount xong)
                err.append(e)
                done.set()
            done.wait()
            if handler:
                handler.cancel()
            if self.attempts in (1, 10) or self.attempts % 100 == 0:
                events.emit("svid_wait", attempts=self.attempts, error=str(err[0])[:200] if err else "")
            time.sleep(self.retry_s)

    def _on_context(self, ctx) -> None:
        now = time.time()
        x = ctx.default_svid
        sid = from_certificate(x.leaf)
        bundle = ctx.x509_bundle_set.get_bundle_for_trust_domain(x.spiffe_id.trust_domain)
        auths = tuple(bundle.x509_authorities) if bundle else ()
        prev = self._svid
        self._gen += 1
        svid = Svid(spiffe_id=sid, chain=tuple(x.cert_chain), key=x.private_key, bundle=auths, generation=self._gen)
        d = svid.describe()
        if prev is None:
            events.emit("svid_issued", **d, attempts=self.attempts, proc_start=events.iso(T_PROC),
                        lib_ready=events.iso(self._t_ready), first_svid_at=events.iso(now),
                        svid_fetch_ms=round((now - self._t_ready) * 1000, 1),
                        proc_to_svid_ms=round((now - T_PROC) * 1000, 1))
        elif prev.serial != svid.serial:
            self.rotations += 1
            ttl = prev.not_after - prev.not_before
            events.emit("svid_rotated", **d, rotation_no=self.rotations, prev_serial=prev.serial,
                        prev_not_before=events.iso(prev.not_before), prev_not_after=events.iso(prev.not_after),
                        rotated_at=events.iso(now), rotation_after_nb_s=round(now - prev.not_before, 1),
                        rotation_before_na_s=round(prev.not_after - now, 1),
                        rotation_frac_ttl=round((now - prev.not_before) / ttl, 4) if ttl else None)
        else:
            events.emit("bundle_updated", serial=svid.serial, bundle_authorities=d["bundle_authorities"])
        self._publish(svid)

    def _api(self):
        from spiffe import WorkloadApiClient
        if self._client is None:
            self._client = WorkloadApiClient(socket_path=self.socket, default_timeout=5)
        return self._client

    def _fetch_jwt(self, audience: str) -> str:
        return self._api().fetch_jwt_svid(audience={audience}).token

    def jwt_authorities(self, refresh: bool = False) -> dict:
        """Khóa công khai JWT-SVID của trust domain mình (kid → key) từ Workload API, cache 60 s."""
        from spiffe import TrustDomain
        now = time.time()
        if not refresh and self._jwt_auth and now - self._jwt_auth[0] < 60:
            return self._jwt_auth[1]
        bset = self._api().fetch_jwt_bundles()
        b = bset.get_bundle_for_trust_domain(TrustDomain(self.trust_domain))
        auths = dict(b.jwt_authorities) if b else {}
        self._jwt_auth = (now, auths)
        return auths


class StaticSource(IdentitySource):
    """Nguồn danh tính cho test: SVID đặt tay, JWT-SVID ký bằng khóa JWT của test PKI."""

    def __init__(self, svid: Svid, jwt_key=None, jwt_kid: str = "test-kid", issuer: str | None = None,
                 jwt_ttl: int = 300) -> None:
        super().__init__()
        self.jwt_key, self.jwt_kid, self.issuer, self.jwt_ttl = jwt_key, jwt_kid, issuer, jwt_ttl
        self._gen = 0
        self.set(svid)

    def set(self, svid: Svid) -> None:
        self._gen += 1
        self._publish(Svid(svid.spiffe_id, svid.chain, svid.key, svid.bundle, self._gen))

    def _fetch_jwt(self, audience: str) -> str:
        now = int(time.time())
        claims = {"sub": str(self.current().spiffe_id), "aud": [audience], "iat": now, "exp": now + self.jwt_ttl}
        if self.issuer:
            claims["iss"] = self.issuer
        return pyjwt.encode(claims, self.jwt_key, algorithm="ES256", headers={"kid": self.jwt_kid, "typ": "JWT"})

    def jwt_authorities(self, refresh: bool = False) -> dict:
        return {self.jwt_kid: self.jwt_key.public_key()} if self.jwt_key else {}


def expect_id(value: str) -> SpiffeID:
    return parse(value)
