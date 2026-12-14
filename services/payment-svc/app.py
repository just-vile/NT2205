"""payment-svc (GĐ3 + GĐ4 + GĐ5) — chạy trên Knative Serving, hai đường vào:

  :8443 mTLS (Track C, "đường trực tiếp")   Service thường `payment-svc-mtls` chọn pod Knative, cổng 8443.
        Nếu request có chữ ký RFC 9421 thì chữ ký cũng được kiểm và bên ký phải trùng peer mTLS.
  :8080 HTTP (Track D, "đường có proxy")    cổng Knative: Kourier → activator → queue-proxy → app. POST/GET
        /payments BẮT BUỘC chữ ký RFC 9421 + JWT-SVID (aud = payment-svc). /healthz, /svid… công khai.

GĐ4 — token ủy quyền của sts (sub, act = bên gọi, aud = payment-svc, cnf, jti, TTL 2 phút) + PEP → OPA.

GĐ5 (Track H) — không secret tĩnh nào trong pod:
  * Vault: đăng nhập bằng JWT-SVID (role payment-svc, bound_subject = SPIFFE ID này, token 10 phút).
  * PostgreSQL `shop.payments`: user động `database/creds/payment-svc` (lease ≤ 15 phút, chỉ SELECT/INSERT +
    UPDATE cột bọc khóa), TLS verify-full bằng trust bundle SPIFFE.
  * Envelope encryption (trustkit/envelope.py): mỗi thanh toán một DEK AES-256-GCM sinh tại đây, AAD =
    "nt2205/payments/v1|tenant|payment_id"; DEK bọc bằng `payments-kek` (Transit, derived theo cùng ngữ cảnh,
    không xuất được). Cột rõ: payment_id, tenant, order_id, actor, jti, policy_version, kek_version; cột mã:
    {amount, currency, user, subject}.
  * `delegation_jti` UNIQUE trong DB: token ủy quyền không dùng lại được kể cả ở replica khác (bổ sung cache RAM).
  * `python app.py rewrap`: Job xoay KEK — bọc lại mọi wdek cũ bằng phiên bản mới nhất qua transit/rewrap (DEK
    không ra khỏi Vault, ciphertext dữ liệu giữ nguyên). Chạy bằng chính image này (cùng digest → cùng SVID).
"""
from __future__ import annotations

import asyncio
import json
import secrets
import sys

import psycopg
from psycopg import errors as pgerr
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from trustkit import events, server
from trustkit.envelope import Envelope, EnvelopeError, Sealed
from trustkit.service import trace_id
from trustkit.service import (InvalidToken, Runtime, Unauthenticated, forbidden_response, invalid_token_response,
                              unauthenticated_response)

rt = Runtime("payment-svc")
KEK = rt.registry.keys.get("payments_kek", "payments-kek")
env = Envelope(rt.vault, KEK)
COLS = ("payment_id, tenant, order_id, actor, delegation_jti, policy_version, trace_id, alg, aad_version, nonce, ct, "
        "wdek, kek_version, created_at, created_by, rewrapped_at")


def _validate(data) -> dict:
    if not isinstance(data, dict):
        raise ValueError("body must be a JSON object")
    oid, amount, cur = data.get("order_id"), data.get("amount"), data.get("currency", "VND")
    if not isinstance(oid, str) or not 1 <= len(oid) <= 64:
        raise ValueError("order_id")
    if not isinstance(amount, int) or isinstance(amount, bool) or not 0 < amount <= 10**12:
        raise ValueError("amount")
    if not isinstance(cur, str) or len(cur) != 3:
        raise ValueError("currency")
    return {"order_id": oid, "amount": amount, "currency": cur}


async def _authn(request: Request):
    tls = bool(getattr(request.state, "tls", False))
    auth = await rt.authenticate(request, require_signature=not tls)
    return auth, await rt.delegation(request, auth)


def _unavailable(reason: str, detail: str = "") -> JSONResponse:
    events.emit("dependency_error", reason=reason, detail=detail[:200])
    return JSONResponse({"error": "temporarily_unavailable", "reason": reason}, status_code=503)


async def create_payment(request: Request):
    try:
        auth, dlg = await _authn(request)
    except Unauthenticated as e:
        return unauthenticated_response(e)
    except InvalidToken as e:
        return invalid_token_response(e)
    dec = await rt.authorize(request, auth, resource={"service": "payment-svc", "type": "payments"},
                             action="create", delegation=dlg)
    if not dec.allow or dlg is None:  # dlg None không thể được Allow (P4 đòi delegation) — phòng thủ thêm
        return forbidden_response(dec)
    try:
        data = _validate(json.loads(await request.body() or b"null"))
    except (ValueError, json.JSONDecodeError) as e:
        return JSONResponse({"error": "bad_request", "field": str(e)[:40]}, status_code=400)
    tid = trace_id(request)
    pid = "p-" + secrets.token_hex(8)
    secret = json.dumps({"amount": data["amount"], "currency": data["currency"], "user": dlg.username,
                         "subject": dlg.sub}, separators=(",", ":")).encode()
    try:
        s = await env.seal(secret, tenant=dlg.tenant, payment_id=pid, trace_id=tid)
    except EnvelopeError as e:
        return _unavailable(f"kek_{e.reason}", e.detail)
    finally:
        del secret

    async def insert(conn):
        cur = await conn.execute(
            "INSERT INTO shop.payments (payment_id, tenant, order_id, actor, delegation_jti, policy_version, trace_id,"
            " alg, aad_version, nonce, ct, wdek, kek_version) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"
            " RETURNING created_at, created_by",
            (pid, dlg.tenant, data["order_id"], dlg.actor, dlg.jti, dec.policy_version, tid, s.alg, s.aad_version,
             s.nonce, s.ct, s.wdek, s.kek_version))
        return await cur.fetchone()

    try:
        created_at, created_by = await rt.db.run(insert)
    except pgerr.UniqueViolation:
        events.emit("delegation", step="verify", decision="deny", reason="delegation_jti_replay_db", caller=auth.caller,
                    jti=dlg.jti, trace_id=tid, detail="jti đã có trong shop.payments (replica khác / sau khởi động lại)")
        return JSONResponse({"error": "invalid_token", "reason": "delegation_jti_replay"}, status_code=401)
    except (psycopg.Error, OSError) as e:
        return _unavailable("db_error", f"{type(e).__name__}: {e}")
    rec = {"payment_id": pid, **data, "subject": dlg.sub, "user": dlg.username, "tenant": dlg.tenant,
           "actor": dlg.actor, "caller": auth.caller, "authn": auth.method, "transport_peer": auth.transport_peer,
           "delegation_jti": dlg.jti, "scope": " ".join(dlg.scopes), "policy_version": dec.policy_version,
           "created_at": created_at.isoformat(), "served_by": events.META.get("pod"),
           "server_svid_serial": rt.source.current().serial, "db_user": created_by,
           "storage": {**s.describe(), "key_name": KEK}}
    events.emit("payment_created", payment_id=pid, order_id=data["order_id"], caller=auth.caller, authn=auth.method,
                subject=dlg.sub, actor=dlg.actor, tenant=dlg.tenant, jti=dlg.jti, policy_version=dec.policy_version,
                key_name=KEK, key_version=s.kek_version, db_user=created_by, trace_id=tid)
    return JSONResponse(rec, status_code=201)


async def _load(pid: str):
    async def q(conn):
        cur = await conn.execute(f"SELECT {COLS} FROM shop.payments WHERE payment_id = %s", (pid,))
        return await cur.fetchone()
    row = await rt.db.run(q)
    return dict(zip([c.strip() for c in COLS.split(",")], row)) if row else None


async def get_payment(request: Request):
    try:
        auth, dlg = await _authn(request)
    except Unauthenticated as e:
        return unauthenticated_response(e)
    except InvalidToken as e:
        return invalid_token_response(e)
    pid = request.path_params["pid"]
    try:
        row = await _load(pid)
    except (psycopg.Error, OSError) as e:
        return _unavailable("db_error", f"{type(e).__name__}: {e}")
    dec = await rt.authorize(request, auth, action="read", delegation=dlg,
                             resource={"service": "payment-svc", "type": "payments", "id": pid,
                                       "owner_tenant": row["tenant"] if row else None})
    if not dec.allow:
        return forbidden_response(dec)
    if not row:
        return JSONResponse({"error": "not_found"}, status_code=404)
    s = Sealed(row["alg"], row["aad_version"], bytes(row["nonce"]), bytes(row["ct"]), row["wdek"], row["kek_version"])
    try:
        pt = json.loads(await env.open(s, tenant=row["tenant"], payment_id=pid, trace_id=trace_id(request)))
    except EnvelopeError as e:
        status = 503 if e.reason in ("vault_permission_denied", "vault_sealed_or_unavailable") else 500
        return JSONResponse({"error": "envelope_open_failed", "reason": e.reason, "payment_id": pid,
                             "kek_version": row["kek_version"]}, status_code=status)
    return JSONResponse({"payment_id": pid, "tenant": row["tenant"], "order_id": row["order_id"], "actor": row["actor"],
                         **pt, "policy_version": row["policy_version"], "created_at": row["created_at"].isoformat(),
                         "db_user_created": row["created_by"], "read_policy_version": dec.policy_version,
                         "storage": {**s.describe(), "key_name": KEK,
                                     "rewrapped_at": row["rewrapped_at"].isoformat() if row["rewrapped_at"] else None}})


app = Starlette(routes=[Route("/payments", create_payment, methods=["POST"]),
                        Route("/payments/{pid}", get_payment, methods=["GET"]), *rt.health_routes()])


async def rewrap(batch: int = 50) -> int:
    """Job xoay KEK: mọi bản ghi kek_version < latest → transit/rewrap (context = ngữ cảnh bản ghi)."""
    from trustkit.envelope import context
    rt.on_started()
    latest = int((await rt.vault.key_info(KEK))["latest_version"])
    events.emit("kek_rewrap_start", key_name=KEK, latest_version=latest)
    done = failed = 0
    skip: list[str] = []
    while True:
        async def pick(conn):
            cur = await conn.execute("SELECT payment_id, tenant, wdek, kek_version FROM shop.payments"
                                     " WHERE kek_version < %s AND NOT (payment_id = ANY(%s))"
                                     " ORDER BY created_at LIMIT %s", (latest, skip, batch))
            return await cur.fetchall()
        rows = await rt.db.run(pick)
        if not rows:
            break
        res = await rt.vault.rewrap_batch(KEK, [(w, context(t, p)) for p, t, w, _ in rows])
        for (pid, tenant, old, oldv), (new, err) in zip(rows, res):
            if err or not new:
                failed += 1
                skip.append(pid)
                events.emit("key_use", key_name=KEK, op="rewrap", decision="deny", reason="rewrap_failed",
                            detail=str(err)[:160], payment_id=pid, tenant=tenant, key_version=oldv)
                continue
            newv = int(new.split(":")[1].lstrip("v"))

            async def upd(conn, pid=pid, old=old, new=new, newv=newv):
                cur = await conn.execute("UPDATE shop.payments SET wdek = %s, kek_version = %s, rewrapped_at = now()"
                                         " WHERE payment_id = %s AND wdek = %s", (new, newv, pid, old))
                return cur.rowcount
            n = await rt.db.run(upd)
            done += n
            events.emit("key_use", key_name=KEK, op="rewrap", decision="allow", reason="ok", payment_id=pid,
                        tenant=tenant, from_version=oldv, key_version=newv, rows=n)
    events.emit("kek_rewrap_done", key_name=KEK, latest_version=latest, rewrapped=done, failed=failed)
    await rt.on_shutdown()
    return 0 if failed == 0 else 1


def main() -> None:
    rt.start()
    if sys.argv[1:2] == ["rewrap"]:
        sys.exit(asyncio.run(rewrap()))
    ctxs = rt.server_contexts()
    server.run([(app, 8443, ctxs.base), (app, 8080, None)], on_started=rt.on_started, on_shutdown=rt.on_shutdown)


if __name__ == "__main__":
    main()
