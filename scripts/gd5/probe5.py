"""Công cụ kiểm thử GĐ5 — chạy TRONG pod (dùng trustkit/httpx/psycopg/cryptography có sẵn trong image), không nằm
trong image. Cách chạy giống scripts/gd4/probe.py: kubectl exec -i POD -- python -c "$BOOT" < (dòng 1: JSON cấu
hình, phần còn lại: file này). Không in token Vault, JWT, mật khẩu DB, DEK — chỉ trạng thái, mã lỗi, metadata.

Chế độ (cfg["mode"]):
  vault  Đăng nhập Vault (auth/jwt) bằng JWT-SVID CỦA POD (aud cfg["aud"], mặc định "vault") với role cfg["role"],
         hoặc bằng JWT tự ký (cfg["forge"] = SPIFFE ID muốn mạo danh — pod không có SVID), rồi chạy cfg["ops"]:
         [{"op": "decrypt"|"encrypt"|"rewrap"|"keyinfo"|"creds"|"sign", ...}] — mỗi op một kết quả (HTTP status +
         mã lỗi Vault). Cuối cùng thu hồi token (revoke-self, kéo theo lease DB nếu có).
  db     Xin credential DB động của cfg["role"] (bằng JWT-SVID của pod) rồi chạy cfg["sql"] (danh sách câu lệnh) qua
         TLS verify-full (CA = cfg["root_pem"]); mỗi câu: ok + số dòng / SQLSTATE + thông báo. Thu hồi token ở cuối.
"""
from __future__ import annotations

import base64
import json
import os
import re
import ssl
import sys
import time

import httpx

from trustkit import events

events.set_sink(sys.stderr)
CFG = json.loads(globals().get("CFG_LINE") or "{}")
VAULT = CFG.get("vault", "https://vault.security.svc:8200")
ISSUER = "https://oidc-discovery.nt2205.lab"


def out(**kw):
    print(json.dumps(kw, ensure_ascii=False, default=str), flush=True)


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def ctx_of(tenant: str, pid: str) -> bytes:
    return f"nt2205/payments/v1|{tenant}|{pid}".encode()


def tls() -> ssl.SSLContext:
    c = ssl.create_default_context(cadata=CFG["root_pem"])
    c.minimum_version = ssl.TLSVersion.TLSv1_3
    return c


def own_jwt(aud: str) -> tuple[str, str]:
    from trustkit.source import WorkloadAPISource
    src = WorkloadAPISource().start()
    svid = src.wait(20)
    return src.fetch_jwt_svid(aud), str(svid.spiffe_id)


def forged_jwt(sub: str, aud: str) -> str:
    import jwt
    from cryptography.hazmat.primitives.asymmetric import ec
    k = ec.generate_private_key(ec.SECP256R1())
    now = int(time.time())
    return jwt.encode({"sub": sub, "aud": [aud], "iss": ISSUER, "iat": now, "exp": now + 300}, k, algorithm="ES256",
                      headers={"kid": "forged-" + os.urandom(4).hex()})


def vault_error(r: httpx.Response) -> str:
    try:
        errs = r.json().get("errors") or []
    except ValueError:
        return r.text[:200]
    # Vault gộp lỗi kiểu "1 error occurred:\n\t* permission denied\n\n" → "permission denied"
    return "; ".join(re.sub(r"^\d+ errors? occurred:\s*", "", e).replace("\n\t* ", "; ").strip(" ;\n\t*")
                     for e in errs)[:200]


def login(c: httpx.Client) -> tuple[dict, str | None]:
    aud = CFG.get("aud", "vault")
    if CFG.get("forge"):
        jwt_, who = forged_jwt(CFG["forge"], aud), f"forged(sub={CFG['forge']})"
    else:
        try:
            jwt_, who = own_jwt(aud)
        except Exception as e:  # noqa: BLE001 — pod không có SVID
            return {"step": "login", "status": None, "error": f"no_svid: {type(e).__name__}: {str(e)[:120]}",
                    "presenter": "none"}, None
    r = c.post("/v1/auth/jwt/login", json={"role": CFG["role"], "jwt": jwt_})
    res = {"step": "login", "role": CFG["role"], "aud": aud, "presenter": who, "status": r.status_code}
    if r.status_code != 200:
        res["error"] = vault_error(r)
        return res, None
    a = r.json()["auth"]
    res.update(policies=a.get("policies"), ttl_s=a.get("lease_duration"), accessor=a.get("accessor"),
               metadata=a.get("metadata"))
    return res, a["client_token"]


def op_req(c, tok, o) -> dict:
    o = {**{k: CFG[k] for k in ("wdek", "tenant", "payment_id") if CFG.get(k)}, **o}   # mặc định từ cfg (wdek qua env)
    k = o.get("key", "payments-kek")
    ctx = ctx_of(o["tenant"], o["payment_id"]) if o.get("tenant") else None
    kind = o["op"]
    if kind == "decrypt":
        method, path, body = "POST", f"transit/decrypt/{k}", {"ciphertext": o["wdek"], "context": b64(ctx)}
    elif kind == "encrypt":
        method, path, body = "POST", f"transit/encrypt/{k}", {"plaintext": b64(os.urandom(32)), "context": b64(ctx)}
    elif kind == "rewrap":
        method, path, body = "POST", f"transit/rewrap/{k}", {"ciphertext": o["wdek"], "context": b64(ctx)}
    elif kind == "keyinfo":
        method, path, body = "GET", f"transit/keys/{k}", None
    elif kind == "creds":
        method, path, body = "GET", f"database/creds/{o['role']}", None
    elif kind == "sign":
        method, path, body = "POST", f"transit/sign/{k}", {"input": b64(b"probe")}
    else:
        raise SystemExit(f"op? {kind}")
    t0 = time.perf_counter()
    r = c.request(method, f"/v1/{path}", json=body, headers={"X-Vault-Token": tok})
    res = {"op": kind, "path": path, "status": r.status_code, "ms": round((time.perf_counter() - t0) * 1000, 1)}
    if r.status_code >= 300:
        res["error"] = vault_error(r)
    else:
        d = r.json().get("data") or {}
        if kind == "decrypt":
            res["plaintext_bytes"] = len(base64.b64decode(d.get("plaintext", "")))   # KHÔNG in DEK
        elif kind in ("encrypt", "rewrap"):
            res["ciphertext_prefix"] = ":".join(d.get("ciphertext", "").split(":")[:2])
        elif kind == "keyinfo":
            res.update({x: d.get(x) for x in ("type", "derived", "latest_version", "min_decryption_version")})
        elif kind == "creds":
            res["username"] = d.get("username")
            res["lease_duration"] = r.json().get("lease_duration")
    return res


def revoke(c, tok):
    if tok:
        c.post("/v1/auth/token/revoke-self", headers={"X-Vault-Token": tok})


def mode_vault():
    with httpx.Client(base_url=VAULT, verify=tls(), timeout=15, trust_env=False) as c:
        lg, tok = login(c)
        results = [op_req(c, tok, o) for o in CFG.get("ops", [])] if tok else []
        revoke(c, tok)
    last = results[-1] if results else lg
    out(login=lg, results=results, status=last.get("status"), error=last.get("error"))


def mode_db():
    import psycopg
    with httpx.Client(base_url=VAULT, verify=tls(), timeout=15, trust_env=False) as c:
        lg, tok = login(c)
        if not tok:
            out(login=lg, status=lg.get("status"), error=lg.get("error"))
            return
        role = CFG.get("db_role", CFG["role"])
        r = c.get(f"/v1/database/creds/{role}", headers={"X-Vault-Token": tok})
        cr = {"op": "creds", "path": f"database/creds/{role}", "status": r.status_code}
        if r.status_code != 200:
            cr["error"] = vault_error(r)
            revoke(c, tok)
            out(login=lg, creds=cr, status=r.status_code, error=cr["error"])
            return
        d = r.json()["data"]
        cr.update(username=d["username"], lease_duration=r.json().get("lease_duration"))
        fd = os.memfd_create("ca", 0)
        os.write(fd, CFG["root_pem"].encode())
        results = []
        try:
            with psycopg.connect(host=CFG.get("host", "pg-rw.data.svc"), dbname="shop", user=d["username"],
                                 password=d["password"], sslmode="verify-full", sslrootcert=f"/proc/self/fd/{fd}",
                                 connect_timeout=5, autocommit=True) as conn:
                tls_info = {"ssl": conn.pgconn.ssl_in_use, "user": d["username"]}
                for q in CFG.get("sql", []):
                    try:
                        cur = conn.execute(q)
                        rows = cur.fetchall() if cur.description else []
                        results.append({"sql": q, "ok": True, "rowcount": cur.rowcount,
                                        "rows": [list(map(str, x)) for x in rows[:5]]})
                    except psycopg.Error as e:
                        results.append({"sql": q, "ok": False, "sqlstate": e.sqlstate,
                                        "error": (str(e).splitlines() or [""])[0][:160]})
        except psycopg.Error as e:
            tls_info = {"connect_error": str(e)[:200]}
        del d
        revoke(c, tok)
    last = results[-1] if results else {}
    out(login=lg, creds=cr, db=tls_info, results=results, status=200 if last.get("ok") else 403 if last else None,
        error=last.get("sqlstate"))


{"vault": mode_vault, "db": mode_db}[CFG["mode"]]()
