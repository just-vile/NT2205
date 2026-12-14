"""Công cụ kiểm thử GĐ4 — chạy TRONG pod, không nằm trong image (dùng trustkit/httpx/cryptography có sẵn).

Cách chạy (scripts/gd4/remote.sh): kubectl exec -i POD -- python -c "$BOOT" < (dòng 1: JSON cấu hình, phần còn
lại: file này). Bí mật (mật khẩu user demo, token, SVID mint) chỉ đi qua stdin — không nằm trong argv/env của
tiến trình, không ghi đĩa. Mỗi kết quả một dòng JSON trên stdout; token chỉ xuất hiện ở khóa "_token" (remote.sh
giữ trong biến shell để dùng tiếp, bỏ trước khi ghi bằng chứng). Mọi khóa khác an toàn để lưu.

Chế độ (cfg["mode"]):
  token     ROPC tới Keycloak (client shop-cli) — chỉ phục vụ kiểm thử; in tóm tắt claim (không có chữ ký).
  edge      HTTPS (TLS 1.3, Root CA nt2205 + hostname) tới gateway :9443 với Bearer token người dùng.
  call      mTLS bằng SVID của pod (hoặc SVID mint trong cfg["pem"]) tới URL, kiểm đúng SPIFFE ID server; tùy chọn
            Bearer (có thể biến đổi: tamper-scope / alg-none / swap-sig) và chữ ký RFC 9421 (đường qua gateway).
  exchange  RFC 8693 tới sts /token (mTLS); actor_token = JWT-SVID của pod (aud sts) hoặc cfg["actor_token"].
  jwtsvid   JWT-SVID của pod cho aud cho trước (để thử "token actor bị đánh cắp").
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import ssl
import sys
import time
from urllib.parse import urlencode, urlsplit

import httpx

from trustkit import events

events.set_sink(sys.stderr)
CFG = json.loads(globals().get("CFG_LINE") or "{}")


def out(**kw):
    print(json.dumps(kw, ensure_ascii=False), flush=True)


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def summary(tok: str | None) -> dict | None:
    """Header + claim không nhạy cảm; KHÔNG in chữ ký hay token."""
    if not tok:
        return None
    try:
        h, c = (json.loads(b64d(p)) for p in tok.split(".")[:2])
    except Exception:  # noqa: BLE001
        return {"parse": "error"}
    keep = ("iss", "sub", "aud", "azp", "scope", "tenant", "preferred_username", "act", "typ", "cnf", "jti")
    s = {"alg": h.get("alg"), "typ_hdr": h.get("typ"), "kid": h.get("kid"), **{k: c[k] for k in keep if k in c}}
    if "exp" in c and "iat" in c:
        s["ttl_s"] = int(c["exp"]) - int(c["iat"])
        s["exp"] = int(c["exp"])
    return s


def mutate(tok: str, how: str | None) -> str:
    if not how:
        return tok
    h, c, sig = tok.split(".")
    if how == "tamper-scope":       # nới scope, giữ chữ ký cũ
        cl = json.loads(b64d(c))
        cl["scope"] = "payments:create payments:read payments:refund"
        return f"{h}.{b64e(json.dumps(cl, separators=(',', ':')).encode())}.{sig}"
    if how == "alg-none":           # tự ký "none"
        hd = json.loads(b64d(h))
        hd["alg"] = "none"
        return f"{b64e(json.dumps(hd, separators=(',', ':')).encode())}.{c}."
    if how == "swap-sig":           # chữ ký ngẫu nhiên đúng độ dài
        return f"{h}.{c}.{b64e(secrets.token_bytes(64))}"
    raise SystemExit(f"unknown mutation {how}")


def root_ctx() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cadata=CFG["root_pem"])
    return ctx


def traceparent() -> tuple[str, str]:
    tid = secrets.token_hex(16)
    return f"00-{tid}-{secrets.token_hex(8)}-01", tid


def _resp(r: httpx.Response, t0: float) -> dict:
    o = {"status": r.status_code, "ms": round((time.perf_counter() - t0) * 1000, 1)}
    try:
        o["body"] = r.json()
    except ValueError:
        o["body"] = r.text[:300]
    if r.headers.get("www-authenticate"):
        o["www_authenticate"] = r.headers["www-authenticate"][:200]
    return o


def _err(e: Exception, t0: float) -> dict:
    cause = e.__cause__ or e.__context__ or e
    return {"status": None, "error_type": type(e).__name__, "error": str(e)[:240],
            "cause": f"{type(cause).__name__}: {cause}"[:240], "ms": round((time.perf_counter() - t0) * 1000, 1)}


def mode_token() -> None:
    form = {"grant_type": "password", "client_id": "shop-cli", "username": CFG["username"],
            "password": CFG["password"], "scope": CFG.get("scope", "openid")}
    t0 = time.perf_counter()
    try:
        with httpx.Client(verify=root_ctx(), timeout=20, trust_env=False) as c:
            r = c.post(CFG["token_url"], data=form)
    except (httpx.HTTPError, OSError) as e:
        out(**_err(e, t0))
        return
    o = {"status": r.status_code, "ms": round((time.perf_counter() - t0) * 1000, 1)}
    body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
    tok = body.get("access_token")
    o.update(claims=summary(tok), error=body.get("error"), error_description=body.get("error_description"),
             token_type=body.get("token_type"), expires_in=body.get("expires_in"), granted_scope=body.get("scope"))
    if tok:
        o["_token"] = tok
    out(**o)


def mode_edge() -> None:
    tp, tid = traceparent()
    hdr = {"traceparent": tp}
    tok = mutate(CFG["bearer"], CFG.get("mutate")) if CFG.get("bearer") else None
    if tok:
        hdr["authorization"] = f"Bearer {tok}"
    body = json.dumps(CFG["json"]).encode() if CFG.get("json") is not None else b""
    if body:
        hdr["content-type"] = "application/json"
    t0 = time.perf_counter()
    o = {"url": CFG["url"], "method": CFG.get("method", "GET"), "trace_id": tid, "bearer": summary(tok)}
    try:
        with httpx.Client(verify=root_ctx(), timeout=CFG.get("timeout", 60), trust_env=False) as c:
            r = c.request(o["method"], CFG["url"], headers=hdr, content=body)
            ext = r.extensions.get("network_stream")
            so = ext.get_extra_info("ssl_object") if ext else None
            o.update(_resp(r, t0), tls_version=so.version() if so else None, cipher=so.cipher()[0] if so else None,
                     server_cert_subject=so.getpeercert().get("subject") if so else None)
    except (httpx.HTTPError, OSError, ssl.SSLError) as e:
        o.update(_err(e, t0))
    out(**o)


def _source():
    from trustkit.source import WorkloadAPISource
    src = WorkloadAPISource().start()
    src.wait(30)
    return src


def _pem_svid(pem: str):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from trustkit.spiffeid import from_certificate
    from trustkit.svid import Svid
    data = pem.encode()
    k = data.index(b"-----BEGIN PRIVATE KEY") if b"-----BEGIN PRIVATE KEY" in data else data.index(b"-----BEGIN EC")
    certs = x509.load_pem_x509_certificates(data[:k])
    return Svid(from_certificate(certs[0]), tuple(certs), serialization.load_pem_private_key(data[k:], None), ())


def _mtls_ctx(expect: str) -> tuple[ssl.SSLContext, dict]:
    """SVID của pod (Workload API) — hoặc SVID mint (cfg pem): không kiểm server (kẻ tấn công không cần)."""
    from trustkit.tls import ClientContexts, _load_cert_chain
    if CFG.get("pem"):
        svid = _pem_svid(CFG["pem"])
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        _load_cert_chain(ctx, svid)
        return ctx, {"client_spiffe_id": str(svid.spiffe_id), "client_serial": format(svid.leaf.serial_number, "x"),
                     "client_cert": "minted"}, None
    src = _source()
    cur = src.current()
    return (ClientContexts(src, log_allow=True, on_event=lambda e: None).for_peers(expect),
            {"client_spiffe_id": str(cur.spiffe_id), "client_serial": cur.serial, "client_cert": "workload-api"}, src)


def mode_call() -> None:
    from trustkit import httpsig
    from trustkit.client import peer_of
    ctx, info, src = _mtls_ctx(CFG["expect"])
    tp, tid = traceparent()
    h = {"traceparent": tp}
    tok = mutate(CFG["bearer"], CFG.get("mutate")) if CFG.get("bearer") else None
    if tok:
        h["authorization"] = f"Bearer {tok}"
    body = json.dumps(CFG["json"]).encode() if CFG.get("json") is not None else b""
    if body:
        h["content-type"] = "application/json"
    u = urlsplit(CFG["url"])
    method = CFG.get("method", "GET")
    if CFG.get("sign"):  # đường qua gateway/Kourier: chữ ký RFC 9421 phủ cả Authorization
        h = httpsig.sign(src.current(), method=method, target_uri=CFG["logical"].rstrip("/") + (u.path or "/"),
                         headers=h, body=body, jwt_svid=src.fetch_jwt_svid(CFG["aud"]))
    o = {"url": CFG["url"], "method": method, "expect": CFG["expect"], "trace_id": tid, **info,
         "bearer": summary(tok), "mutate": CFG.get("mutate")}
    repeat = int(CFG.get("repeat", 1))
    t0 = time.perf_counter()
    try:
        with httpx.Client(verify=ctx, timeout=CFG.get("timeout", 60), trust_env=False) as c:
            runs = []
            for i in range(repeat):
                t0 = time.perf_counter()
                hh = dict(h)
                if i and not CFG.get("sign"):  # lần lặp: traceparent mới, cùng token (phát lại token)
                    hh["traceparent"], _ = traceparent()
                r = c.request(method, CFG["url"], headers=hh, content=body)
                peer = peer_of(r)
                rr = _resp(r, t0)
                rr.update(server_spiffe_id=peer.spiffe_id if peer else None,
                          server_serial=peer.serial if peer else None, tls_version=peer.tls_version if peer else None,
                          trace_id=hh["traceparent"].split("-")[1])
                runs.append(rr)
            o.update(runs[0])
            if repeat > 1:
                o["repeats"] = runs[1:]
    except (httpx.HTTPError, OSError, ssl.SSLError) as e:
        o.update(_err(e, t0))
    out(**o)


def mode_exchange() -> None:
    from trustkit.client import peer_of
    ctx, info, src = _mtls_ctx(CFG["expect"])
    actor = CFG.get("actor_token") or src.fetch_jwt_svid(CFG["expect"])
    form = {"grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": mutate(CFG["subject_token"], CFG.get("mutate")),
            "subject_token_type": CFG.get("subject_token_type", "urn:ietf:params:oauth:token-type:access_token"),
            "actor_token": actor, "actor_token_type": "urn:ietf:params:oauth:token-type:jwt"}
    for k in ("audience", "scope", "resource", "requested_token_type"):
        if CFG.get(k) is not None:
            form[k] = CFG[k]
    tp, tid = traceparent()
    o = {"url": CFG["url"], "trace_id": tid, **info, "subject": summary(form["subject_token"]),
         "actor": summary(actor), "actor_source": "stolen" if CFG.get("actor_token") else "own-jwt-svid",
         "requested": {k: form.get(k) for k in ("audience", "scope", "resource")}}
    t0 = time.perf_counter()
    try:
        with httpx.Client(verify=ctx, timeout=30, trust_env=False) as c:
            r = c.post(CFG["url"], content=urlencode(form).encode(),
                       headers={"content-type": "application/x-www-form-urlencoded", "traceparent": tp})
            peer = peer_of(r)
            rr = _resp(r, t0)
            b = rr.get("body") if isinstance(rr.get("body"), dict) else {}
            tok = b.pop("access_token", None)
            if tok:
                b["access_token"] = "<redacted>"
                rr["issued"] = summary(tok)
                rr["_token"] = tok
            o.update(rr, server_spiffe_id=peer.spiffe_id if peer else None,
                     cache_control=r.headers.get("cache-control"))
    except (httpx.HTTPError, OSError, ssl.SSLError) as e:
        o.update(_err(e, t0))
    out(**o)


def mode_jwtsvid() -> None:
    src = _source()
    tok = src.fetch_jwt_svid(CFG["aud"])
    out(owner=str(src.current().spiffe_id), claims=summary(tok), _token=tok)


{"token": mode_token, "edge": mode_edge, "call": mode_call, "exchange": mode_exchange,
 "jwtsvid": mode_jwtsvid}[CFG["mode"]]()
