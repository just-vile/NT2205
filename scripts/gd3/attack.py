"""Công cụ tấn công cho test âm GĐ3 — chạy TRONG pod (kubectl exec -i ... python - <mode> ...), không nằm trong image.

Dùng thư viện có sẵn trong image service (trustkit, httpx, cryptography). Mỗi kết quả một dòng JSON trên stdout.

  python - tls URL [--svid] [--no-cert] [--self-signed SPIFFE_ID] [--pem-env VAR] [--tls12] [--plain]
      Client TLS của kẻ tấn công tới listener mTLS. --svid: dùng SVID của chính pod (Workload API);
      --self-signed: CA tự dựng (trong RAM) ký chứng chỉ mang SPIFFE ID tùy ý; --pem-env: chain + khóa PEM
      (ví dụ SVID do `spire-server x509 mint` cấp, đã hết hạn) lấy từ biến môi trường.
  python - httpsig URL CASE...   (request đã ký lấy từ biến môi trường REQS = JSON lines base64)
      Gửi request đã ký (bắt được ở proxy) theo các biến thể: original, replay, tamper-body, tamper-body-digest,
      tamper-x-user, inject-x-user, strip-signature, bearer-only, resign-own-svid, victim-cert-own-key,
      sign-pem (ký bằng chain/khóa ở --pem-env), self-signed-sign ID.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import os
import ssl
import sys
import time

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from trustkit import events, httpsig
from trustkit.spiffeid import parse
from trustkit.svid import Svid

events.set_sink(sys.stderr)


def out(**kw):
    print(json.dumps(kw, ensure_ascii=False), flush=True)


def _now():
    return dt.datetime.now(dt.timezone.utc)


def rogue_svid(spiffe_id: str) -> Svid:
    """CA tự dựng 2 tầng + leaf đúng profile X.509-SVID (1 URI SAN, CA:FALSE). Không có trong bundle nt2205.lab."""
    rk = ec.generate_private_key(ec.SECP256R1())
    rn = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "attacker root")])
    root = (x509.CertificateBuilder().subject_name(rn).issuer_name(rn).public_key(rk.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(_now() - dt.timedelta(minutes=5))
            .not_valid_after(_now() + dt.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(rk.public_key()), critical=False)
            .sign(rk, hashes.SHA256()))
    lk = ec.generate_private_key(ec.SECP256R1())
    leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SPIRE")]))
            .issuer_name(rn).public_key(lk.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(_now() - dt.timedelta(minutes=1)).not_valid_after(_now() + dt.timedelta(hours=1))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(True, False, True, True, False, False, False, False, False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]),
                           critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(rk.public_key()), critical=False)
            .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(spiffe_id)]), critical=False)
            .sign(rk, hashes.SHA256()))
    return Svid(parse(spiffe_id), (leaf, root), lk, (root,))


def pem_svid(var: str) -> Svid:
    data = os.environ[var].encode()
    k = data.index(b"-----BEGIN PRIVATE KEY") if b"-----BEGIN PRIVATE KEY" in data else data.index(b"-----BEGIN EC")
    certs = x509.load_pem_x509_certificates(data[:k])
    key = serialization.load_pem_private_key(data[k:], None)
    from trustkit.spiffeid import from_certificate
    return Svid(from_certificate(certs[0]), tuple(certs), key, ())


def _ctx(args) -> tuple[ssl.SSLContext, dict]:
    info = {}
    if "--svid" in args:
        from trustkit.source import WorkloadAPISource
        from trustkit.tls import ClientContexts
        src = WorkloadAPISource().start()
        svid = src.wait(30)
        info["client_spiffe_id"] = str(svid.spiffe_id)
        expect = args[args.index("--expect") + 1]
        return ClientContexts(src, on_event=lambda e: info.setdefault("client_check", e)).for_peers(expect), info
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # kẻ tấn công không cần kiểm server
    if "--tls12" in args:
        ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    svid = None
    if "--self-signed" in args:
        svid = rogue_svid(args[args.index("--self-signed") + 1])
    elif "--pem-env" in args:
        svid = pem_svid(args[args.index("--pem-env") + 1])
    if svid is not None:
        from trustkit.tls import _load_cert_chain
        _load_cert_chain(ctx, svid)
        leaf = svid.leaf
        info.update(client_cert_id=str(svid.spiffe_id), client_cert_issuer=leaf.issuer.rfc4514_string(),
                    client_cert_not_after=leaf.not_valid_after_utc.isoformat(),
                    client_cert_expired=leaf.not_valid_after_utc < _now(), chain_len=len(svid.chain))
    else:
        info["client_cert"] = None
    return ctx, info


def mode_tls(url: str, args: list[str]) -> None:
    body = json.dumps({"order_id": "o-attack", "amount": 1, "currency": "VND"}).encode()
    t0 = time.time()
    if "--plain" in args:  # HTTP thường vào cổng TLS
        import socket
        from urllib.parse import urlsplit
        u = urlsplit(url)
        with socket.create_connection((u.hostname, u.port), timeout=10) as s:
            s.sendall(b"POST /payments HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n{}")
            try:
                data = s.recv(200)
            except OSError as e:
                data = repr(e).encode()
        out(mode="tls", url=url, variant="plain-http", t_start=t0, t_end=time.time(),
            result="accepted" if data.startswith(b"HTTP/1.1 2") else "rejected", response=data[:80].decode("latin-1"))
        return
    ctx, info = _ctx(args)
    try:
        with httpx.Client(verify=ctx, timeout=20, trust_env=False) as c:
            r = c.post(url, content=body, headers={"content-type": "application/json"})
        out(mode="tls", url=url, t_start=t0, t_end=time.time(), result="accepted" if r.status_code < 300 else "rejected",
            stage="http", status=r.status_code, body=r.text[:200], **info)
    except Exception as e:
        cause, seen = e, 0
        while (cause.__cause__ or cause.__context__) is not None and seen < 10:  # httpx → httpcore → ssl
            cause, seen = cause.__cause__ or cause.__context__, seen + 1
        code = next((getattr(x, "code", None) for x in _chain(e) if isinstance(getattr(x, "code", None), str)), None)
        out(mode="tls", url=url, t_start=t0, t_end=time.time(), result="rejected", stage="tls", status=None,
            error=f"{type(e).__name__}: {e}"[:240], cause=f"{type(cause).__name__}: {cause}"[:240],
            client_reason=code, **info)


def _chain(e):
    seen = 0
    while e is not None and seen < 10:
        yield e
        e, seen = e.__cause__ or e.__context__, seen + 1


def _send(url, req, variant, **extra):
    h = dict(req["headers"])
    t0 = time.time()
    try:
        r = httpx.request(req["method"], url, headers=h, content=req["body"].encode() if isinstance(req["body"], str)
                          else req["body"], timeout=60, trust_env=False)
        try:
            b = r.json()
        except ValueError:
            b = {"raw": r.text[:120]}
        out(mode="httpsig", variant=variant, url=url, status=r.status_code, reason=b.get("reason"),
            result="accepted" if r.status_code < 300 else "rejected", trace_id=h.get("traceparent", "--").split("-")[1],
            t_start=t0, t_end=time.time(), **extra)
    except httpx.HTTPError as e:
        out(mode="httpsig", variant=variant, url=url, status=None, result="error", error=str(e)[:200], **extra)


def _src_own():
    from trustkit.source import WorkloadAPISource
    src = WorkloadAPISource().start()
    src.wait(30)
    return src


def mode_httpsig(url: str, cases: list[str]) -> None:
    reqs = [json.loads(line) for line in base64.b64decode(os.environ["REQS"]).decode().splitlines() if line.strip()]
    for case in cases:  # dạng tên#chỉ_số=tham_số — chỉ số = request nào trong lô đã ký
        head, _, arg = case.partition("=")
        name, _, idx = head.partition("#")
        i = int(idx or 0)

        def take():
            return json.loads(json.dumps(reqs[i]))  # bản sao, sửa không ảnh hưởng lô gốc
        if name == "original":
            _send(url, take(), "original")
        elif name == "replay":  # phát lại nguyên request đã được chấp nhận trước đó
            _send(url, take(), "replay", note=f"request #{i} again (same nonce)")
        elif name == "unsigned":  # pod không có SVID gửi request trần qua Kourier
            r = take()
            _send(url, {**r, "headers": {"content-type": "application/json", "x-user": "alice",
                                         "traceparent": r["headers"]["traceparent"]}}, "unsigned")
        elif name == "tamper-body":
            r = take()
            r["body"] = r["body"].replace('"amount":1000', '"amount":999000')
            _send(url, r, "tamper-body", note="body changed, Content-Digest kept")
        elif name == "tamper-body-digest":
            r = take()
            r["body"] = r["body"].replace('"amount":1000', '"amount":999000')
            r["headers"]["content-digest"] = "sha-256=:" + base64.b64encode(
                hashlib.sha256(r["body"].encode()).digest()).decode() + ":"
            _send(url, r, "tamper-body-digest", note="body changed, Content-Digest recomputed")
        elif name == "tamper-x-user":
            r = take()
            r["headers"]["x-user"] = "mallory"
            _send(url, r, "tamper-x-user", note="X-User alice→mallory")
        elif name == "inject-x-user":  # request ký không có X-User; proxy chèn
            r = take()
            assert "x-user" not in r["headers"], "need a request signed without x-user"
            r["headers"]["x-user"] = "mallory"
            _send(url, r, "inject-x-user", note="unsigned X-User added by proxy")
        elif name == "strip-signature":
            r = take()
            for k in ("signature", "signature-input"):
                r["headers"].pop(k)
            _send(url, r, "strip-signature", note="JWT-SVID + cert kept, signature removed")
        elif name == "bearer-only":
            r = take()
            h = {k: v for k, v in r["headers"].items() if k in ("content-type", "x-user", "workload-identity",
                                                                    "traceparent")}
            _send(url, {**r, "headers": h}, "bearer-only", note="only stolen JWT-SVID")
        elif name == "resign-own-svid":  # JWT-SVID đánh cắp + chữ ký hợp lệ bằng SVID của chính pod tấn công
            r = take()
            src = _src_own()
            h = {k: v for k, v in r["headers"].items() if k in ("content-type", "x-user", "traceparent")}
            signed = httpsig.sign(src.current(), method=r["method"], target_uri=arg + r["path"], headers=h,
                                  body=r["body"].encode(), jwt_svid=r["headers"]["workload-identity"])
            _send(url, {**r, "headers": signed}, "resign-own-svid", signer=str(src.current().spiffe_id),
                  note="stolen JWT-SVID, attacker's own valid SVID signs")
        elif name == "victim-cert-own-key":  # JWT + chứng chỉ (công khai) của order-svc, ký bằng khóa khác
            r = take()
            fake = rogue_svid("spiffe://nt2205.lab/ns/shop/sa/order-svc")
            h = {k: v for k, v in r["headers"].items() if k in ("content-type", "x-user", "traceparent")}
            signed = httpsig.sign(fake, method=r["method"], target_uri=arg + r["path"], headers=h,
                                  body=r["body"].encode(), jwt_svid=r["headers"]["workload-identity"])
            for k in ("workload-certificate", "workload-certificate-chain"):
                signed[k] = r["headers"][k]
            victim_keyid = r["headers"]["signature-input"].split('keyid="')[1].split('"')[0]
            signed["signature-input"] = signed["signature-input"].replace(fake.x5t, victim_keyid)
            _send(url, {**r, "headers": signed}, "victim-cert-own-key", note="victim cert+JWT, attacker key")
        elif name in ("sign-pem", "self-signed-sign"):
            r = take()
            svid = pem_svid(arg.split("|")[0]) if name == "sign-pem" else rogue_svid(arg.split("|")[0])
            base = arg.split("|")[1]
            h = {k: v for k, v in r["headers"].items() if k in ("content-type", "x-user", "traceparent")}
            signed = httpsig.sign(svid, method=r["method"], target_uri=base + r["path"], headers=h,
                                  body=r["body"].encode(), jwt_svid=r["headers"]["workload-identity"])
            _send(url, {**r, "headers": signed}, name, signer_cert=str(svid.spiffe_id),
                  signer_cert_not_after=svid.leaf.not_valid_after_utc.isoformat())
        elif name == "delayed-replay":
            r = take()
            created = int(r["headers"]["signature-input"].split("created=")[1].split(";")[0])
            wait = created + 60 + 30 + 5 - time.time()
            if wait > 0:
                time.sleep(wait)
            _send(url, r, "delayed-replay", note=f"replayed {int(time.time() - created)} s after created")
        else:
            out(mode="httpsig", variant=name, result="error", error="unknown case")


if __name__ == "__main__":
    mode, url, rest = sys.argv[1], sys.argv[2], sys.argv[3:]
    {"tls": lambda: mode_tls(url, rest), "httpsig": lambda: mode_httpsig(url, rest)}[mode]()
