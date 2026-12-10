"""CLI chạy trong pod (kubectl exec) với SVID của chính pod — công cụ kiểm thử, không mở cổng nào.

  python -m trustkit.cli whoami
  python -m trustkit.cli call URL --expect SPIFFE_ID [--method POST] [--json '{...}'] [-H k:v]...
                              [--sign --aud SPIFFE_ID --logical https://payment-svc.shop.svc] [--trace]
  python -m trustkit.cli sign --target https://payment-svc.shop.svc/payments --aud SPIFFE_ID
                              [--method POST] [--json '{...}'] [-H k:v]... [--count N] [--jwt-aud SPIFFE_ID]
      → mỗi dòng một request đã ký {method, path, headers, body} (để test phát lại / sửa ở pod khác).
      Chỉ ai exec được vào pod (đã có quyền dùng SVID của pod) mới dùng được lệnh này.

Kết quả luôn là JSON một dòng; mã thoát 0 = HTTP 2xx, 1 = HTTP khác, 2 = lỗi kết nối/TLS.
"""
from __future__ import annotations

import argparse
import json
import secrets
import ssl
import sys
import time
from urllib.parse import urlsplit

import httpx

from . import events, httpsig
from .client import peer_of
from .source import WorkloadAPISource
from .tls import ClientContexts


def _headers(pairs) -> dict:
    out = {}
    for p in pairs or []:
        k, _, v = p.partition(":")
        out[k.strip().lower()] = v.strip()
    return out


def _source(timeout: float = 30) -> WorkloadAPISource:
    events.set_sink(sys.stderr)  # sự kiện svid_* ra stderr, stdout chỉ có kết quả
    src = WorkloadAPISource().start()
    src.wait(timeout)
    return src


def cmd_whoami(a) -> int:
    print(json.dumps(_source().current().describe()))
    return 0


def cmd_call(a) -> int:
    src = _source()
    h = _headers(a.header)
    body = a.json.encode() if a.json else b""
    if a.json:
        h["content-type"] = "application/json"
    if a.trace:
        h["traceparent"] = f"00-{secrets.token_hex(16)}-{secrets.token_hex(8)}-01"
    u = urlsplit(a.url)
    if a.sign:
        h = httpsig.sign(src.current(), method=a.method, target_uri=a.logical.rstrip("/") + (u.path or "/") +
                         (f"?{u.query}" if u.query else ""), headers=h, body=body,
                         jwt_svid=src.fetch_jwt_svid(a.aud))
    ctx = ClientContexts(src, log_allow=True, on_event=lambda e: None).for_peers(a.expect)
    out = {"url": a.url, "expect": a.expect, "local_spiffe_id": str(src.current().spiffe_id),
           "local_serial": src.current().serial, "traceparent": h.get("traceparent")}
    t0 = time.perf_counter()
    try:
        with httpx.Client(verify=ctx, timeout=a.timeout, trust_env=False) as c:
            r = c.request(a.method, a.url, headers=h, content=body)
            peer = peer_of(r)
            out.update(status=r.status_code, ms=round((time.perf_counter() - t0) * 1000, 1),
                       server_spiffe_id=peer.spiffe_id if peer else None, server_serial=peer.serial if peer else None,
                       tls_version=peer.tls_version if peer else None, cipher=peer.cipher if peer else None)
            try:
                out["body"] = r.json()
            except ValueError:
                out["body"] = r.text[:500]
        print(json.dumps(out))
        return 0 if 200 <= out["status"] < 300 else 1
    except (httpx.HTTPError, ssl.SSLError, OSError) as e:
        cause = e.__cause__ or e.__context__ or e
        out.update(status=None, error_type=type(e).__name__, error=str(e)[:300],
                   cause=f"{type(cause).__name__}: {cause}"[:300], reason=getattr(cause, "code", None),
                   ms=round((time.perf_counter() - t0) * 1000, 1))
        print(json.dumps(out))
        return 2


def cmd_sign(a) -> int:
    src = _source()
    u = urlsplit(a.target)
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    for _ in range(a.count):
        h = _headers(a.header)
        body = a.json.encode() if a.json else b""
        if a.json:
            h["content-type"] = "application/json"
        h["traceparent"] = f"00-{secrets.token_hex(16)}-{secrets.token_hex(8)}-01"
        signed = httpsig.sign(src.current(), method=a.method, target_uri=a.target, headers=h, body=body,
                              jwt_svid=src.fetch_jwt_svid(a.jwt_aud or a.aud))
        print(json.dumps({"method": a.method, "path": path, "headers": signed, "body": body.decode(),
                          "signer": str(src.current().spiffe_id), "signer_serial": src.current().serial}))
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="trustkit")
    sp = p.add_subparsers(dest="cmd", required=True)
    sp.add_parser("whoami")
    c = sp.add_parser("call")
    c.add_argument("url")
    c.add_argument("--expect", required=True)
    c.add_argument("--method", default="GET")
    c.add_argument("--json")
    c.add_argument("-H", "--header", action="append")
    c.add_argument("--sign", action="store_true")
    c.add_argument("--aud")
    c.add_argument("--logical")
    c.add_argument("--trace", action="store_true")
    c.add_argument("--timeout", type=float, default=60)
    s = sp.add_parser("sign")
    s.add_argument("--target", required=True)
    s.add_argument("--aud", required=True)
    s.add_argument("--jwt-aud")
    s.add_argument("--method", default="POST")
    s.add_argument("--json")
    s.add_argument("-H", "--header", action="append")
    s.add_argument("--count", type=int, default=1)
    a = p.parse_args(argv)
    if a.cmd == "call" and a.sign and not (a.aud and a.logical):
        p.error("--sign needs --aud and --logical")
    return {"whoami": cmd_whoami, "call": cmd_call, "sign": cmd_sign}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
