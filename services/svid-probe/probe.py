"""svid-probe — workload thăm dò danh tính cho GĐ2 (Track A, B).

Chạy dưới service account của từng service (order/payment/report-svc, sts, gateway), nhận X.509-SVID qua
SPIFFE Workload API (socket do SPIFFE CSI driver mount) và:
  * in ra SPIFFE ID nhận được, so với SPIFFE ID mong đợi trong registry (EXPECTED_SPIFFE_ID);
  * đo thời gian từ lúc tiến trình khởi động tới khi có SVID đầu tiên (Track B);
  * ghi mỗi lần SVID xoay vòng (serial mới) kèm thời điểm so với notBefore/notAfter của SVID cũ;
  * chỉ mở cổng HTTP sau khi đã có SVID (service không nhận request khi chưa có danh tính — tiền đề AT-05).

Mỗi sự kiện là một dòng JSON trên stdout (`kubectl logs`), scripts/gd2.sh gom lại thành
evidence/D2_credential_lifecycle.csv. Không ghi khóa riêng ra log hay HTTP.

  python probe.py                  # chạy dài hạn (Deployment / Knative)
  python probe.py fetch [--timeout S] [--jwt-aud AUD]   # thử lấy SVID một lần (test âm: pod rogue, sai image)
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def _proc_start_epoch() -> float:
    """Thời điểm kernel tạo tiến trình (độ phân giải 1 tick = 10 ms), trước khi Python nạp thư viện."""
    try:
        with open("/proc/self/stat") as f:
            fields = f.read().rsplit(")", 1)[1].split()
        start_ticks = int(fields[19])  # trường 22 trong proc(5), đếm từ sau "comm"
        with open("/proc/stat") as f:
            btime = next(int(l.split()[1]) for l in f if l.startswith("btime"))
        return btime + start_ticks / os.sysconf("SC_CLK_TCK")
    except Exception:
        return time.time()


T_PROC = _proc_start_epoch()
T_IMPORT0 = time.time()

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from spiffe import WorkloadApiClient  # noqa: E402
from spiffe.spiffe_id.spiffe_id import SpiffeId  # noqa: E402

T_READY = time.time()  # thư viện đã nạp, sắp gọi Workload API

SERVICE = os.environ.get("SERVICE", "unknown")
EXPECTED = os.environ.get("EXPECTED_SPIFFE_ID", "")
SOCKET = os.environ.get("SPIFFE_ENDPOINT_SOCKET", "unix:///spiffe-workload-api/spire-agent.sock")
META = {k: os.environ.get(v, "") for k, v in
        {"pod": "POD_NAME", "namespace": "POD_NAMESPACE", "node": "NODE_NAME", "pod_ip": "POD_IP",
         "service_account": "SERVICE_ACCOUNT"}.items()}
PORT = int(os.environ.get("PORT", "8080"))


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def emit(event: str, **kw) -> None:
    rec = {"ts": iso(time.time()), "event": event, "service": SERVICE, **META, **kw}
    print(json.dumps(rec, ensure_ascii=False), flush=True)


def describe(svid) -> dict:
    leaf: x509.Certificate = svid.leaf
    chain = svid.cert_chain
    uris = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value \
        .get_values_for_type(x509.UniformResourceIdentifier)
    nb, na = leaf.not_valid_before_utc.timestamp(), leaf.not_valid_after_utc.timestamp()
    return {
        "spiffe_id": str(svid.spiffe_id),
        "uri_sans": uris,
        "serial": format(leaf.serial_number, "x"),
        "not_before": iso(nb), "not_after": iso(na), "ttl_s": round(na - nb),
        "key": f"{leaf.public_key().curve.name}" if hasattr(leaf.public_key(), "curve") else type(leaf.public_key()).__name__,
        "sig_alg": leaf.signature_algorithm_oid._name,
        "issuer": leaf.issuer.rfc4514_string(),
        "chain_len": len(chain),
        "x5t_s256": leaf.fingerprint(hashes.SHA256()).hex(),
        "_nb": nb, "_na": na,
    }


class State:
    lock = threading.Lock()
    svid: dict | None = None
    chain_pem: str = ""
    bundle_pem: str = ""
    bundle_fps: list[str] = []
    first_at: float | None = None
    attempts = 0
    rotations = 0
    ready = threading.Event()


def on_context(ctx) -> None:
    now = time.time()
    svid = ctx.default_svid
    d = describe(svid)
    bundle = ctx.x509_bundle_set.get_bundle_for_trust_domain(svid.spiffe_id.trust_domain)
    auths = list(bundle.x509_authorities) if bundle else []
    fps = sorted(a.fingerprint(hashes.SHA256()).hex()[:16] for a in auths)
    with State.lock:
        prev = State.svid
        State.svid = d
        State.chain_pem = "".join(c.public_bytes(serialization.Encoding.PEM).decode() for c in svid.cert_chain)
        State.bundle_pem = "".join(a.public_bytes(serialization.Encoding.PEM).decode() for a in auths)
        bundle_changed = fps != State.bundle_fps
        State.bundle_fps = fps
    pub = {k: v for k, v in d.items() if not k.startswith("_")}
    match = d["spiffe_id"] == EXPECTED if EXPECTED else None
    if prev is None:
        State.first_at = now
        emit("svid_issued", **pub, expected_spiffe_id=EXPECTED, id_match=match, attempts=State.attempts,
             proc_start=iso(T_PROC), lib_ready=iso(T_READY), first_svid_at=iso(now),
             import_ms=round((T_READY - T_IMPORT0) * 1000, 1),
             svid_fetch_ms=round((now - T_READY) * 1000, 1),
             proc_to_svid_ms=round((now - T_PROC) * 1000, 1),
             bundle_authorities=fps)
        State.ready.set()
    elif prev["serial"] != d["serial"]:
        State.rotations += 1
        ttl = prev["_na"] - prev["_nb"]
        emit("svid_rotated", **pub, expected_spiffe_id=EXPECTED, id_match=match, rotation_no=State.rotations,
             prev_serial=prev["serial"], prev_not_before=prev["not_before"], prev_not_after=prev["not_after"],
             rotated_at=iso(now),
             rotation_after_nb_s=round(now - prev["_nb"], 1),
             rotation_before_na_s=round(prev["_na"] - now, 1),
             rotation_frac_ttl=round((now - prev["_nb"]) / ttl, 4) if ttl else None,
             bundle_authorities=fps)
    elif bundle_changed:
        emit("bundle_updated", serial=d["serial"], bundle_authorities=fps)


def watch() -> None:
    """Stream FetchX509SVID. Khi chưa có entry khớp, Agent trả PermissionDenied và đóng stream: thử lại 200 ms."""
    while True:
        State.attempts += 1
        done = threading.Event()
        err: list[Exception] = []

        def on_error(e: Exception) -> None:
            err.append(e)
            done.set()

        try:
            client = WorkloadApiClient(socket_path=SOCKET)
            # retry_connect=False: py-spiffe tự thử lại với backoff mũ (tới 5 s) làm sai số đo; vòng ngoài thử lại đều 200 ms.
            handler = client.stream_x509_contexts(on_success=on_context, on_error=on_error, retry_connect=False)
        except Exception as e:  # socket chưa có (CSI chưa mount xong)
            err.append(e)
            done.set()
            handler = None
        done.wait()
        if handler:
            handler.cancel()
        if State.attempts in (1, 10) or State.attempts % 100 == 0:
            emit("svid_wait", attempts=State.attempts, error=str(err[0])[:200] if err else "")
        time.sleep(0.2)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # không ghi access log (giữ stdout chỉ có sự kiện danh tính)
        pass

    def _send(self, code: int, body: dict | str, ctype="application/json") -> None:
        data = (json.dumps(body, indent=1) if isinstance(body, dict) else body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        with State.lock:
            d = dict(State.svid or {})
        pub = {k: v for k, v in d.items() if not k.startswith("_")}
        if self.path in ("/", "/svid"):
            self._send(200, {"service": SERVICE, **META, **pub, "expected_spiffe_id": EXPECTED,
                             "id_match": pub.get("spiffe_id") == EXPECTED, "rotations": State.rotations,
                             "first_svid_at": iso(State.first_at) if State.first_at else None,
                             "bundle_authorities": State.bundle_fps})
        elif self.path == "/chain.pem":     # chứng chỉ (công khai) leaf + CA trung gian, không có khóa
            self._send(200, State.chain_pem, "application/x-pem-file")
        elif self.path == "/bundle.pem":
            self._send(200, State.bundle_pem, "application/x-pem-file")
        elif self.path == "/healthz":
            self._send(200 if State.ready.is_set() else 503, {"ready": State.ready.is_set()})
        else:
            self._send(404, {"error": "not found"})


def serve() -> None:
    emit("probe_start", expected_spiffe_id=EXPECTED, socket=SOCKET, proc_start=iso(T_PROC),
         import_ms=round((T_READY - T_IMPORT0) * 1000, 1))
    threading.Thread(target=watch, daemon=True).start()
    State.ready.wait()                       # chưa có SVID thì chưa mở cổng
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    emit("listening", port=PORT)
    srv.serve_forever()


def fetch_once(timeout: float, jwt_aud: str | None) -> int:
    """Một lần FetchX509SVID (và JWT-SVID nếu yêu cầu). Mã thoát 0 = có SVID, 2 = bị từ chối / hết giờ."""
    t0 = time.time()
    last = ""
    while time.time() - t0 < timeout:
        try:
            client = WorkloadApiClient(socket_path=SOCKET, default_timeout=5)
            svid = client.fetch_x509_svid()
            d = {k: v for k, v in describe(svid).items() if not k.startswith("_")}
            out = {"result": "svid", "after_ms": round((time.time() - t0) * 1000), **d}
            if jwt_aud:
                j = client.fetch_jwt_svid(audience={jwt_aud})
                out["jwt_svid"] = j.token
            print(json.dumps(out))
            return 0
        except Exception as e:
            last = f"{type(e).__name__}: {e}"
            time.sleep(0.5)
    print(json.dumps({"result": "no_svid", "after_ms": round((time.time() - t0) * 1000),
                      "error": last[:300], **META}))
    return 2


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "fetch":
        args = sys.argv[2:]
        to = float(args[args.index("--timeout") + 1]) if "--timeout" in args else 20.0
        aud = args[args.index("--jwt-aud") + 1] if "--jwt-aud" in args else None
        sys.exit(fetch_once(to, aud))
    SpiffeId(EXPECTED) if EXPECTED else None  # kiểm tra cú pháp ID mong đợi
    serve()
