"""GĐ6 — monitor chạy TRONG pod service (kubectl exec, image có trustkit). Mỗi lần thử in MỘT dòng JSON ra stdout.

  python mon.py mtls  URL EXPECT_SPIFFE_ID [--interval 1] [--max 900]
        kết nối MỚI mỗi lần (không keep-alive) bằng SVID của chính pod, đòi đúng SPIFFE ID bên kia:
        {"t", "probe":"mtls", "ok", "status", "server_serial", "server_not_after", "reason", "detail", "ms"}
  python mon.py wlapi AUD [--interval 1] [--max 900]
        hỏi Workload API (SPIRE Agent) một X.509-SVID và một JWT-SVID (aud = AUD) MỚI mỗi lần:
        {"t", "probe":"wlapi", "ok", "x509_serial", "x509_not_after", "jwt_exp", "reason", "detail"}

  python mon.py vault ROLE [--addr https://vault.security.svc:8200] [--interval 2]
        mỗi lần: JWT-SVID (aud vault) từ Agent → POST auth/jwt/login (role ROLE) → revoke-self ngay (không giữ token):
        {"t", "probe":"vault", "ok", "status", "reason", "detail", "ms"}

Dừng khi stdin đóng (bên điều khiển đóng ống) hoặc quá --max giây. Không in token hay khóa riêng nào.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
from datetime import datetime, timezone

stop = threading.Event()


def _watch_stdin() -> None:
    try:
        for _ in sys.stdin:
            pass
    except Exception:  # noqa: BLE001
        pass
    stop.set()


def iso(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def out(r: dict) -> None:
    sys.stdout.write(json.dumps(r) + "\n")
    sys.stdout.flush()


def run_mtls(a) -> None:
    import httpx
    from trustkit import events
    events.set_sink(sys.stderr)
    from trustkit.client import peer_of
    from trustkit.source import WorkloadAPISource
    from trustkit.tls import ClientContexts

    src = WorkloadAPISource().start()
    src.wait(60)
    last: list = [None]
    cc = ClientContexts(src, on_event=lambda e: last.__setitem__(0, e))
    end = time.time() + a.max
    while not stop.is_set() and time.time() < end:
        t = time.time()
        last[0] = None
        r = {"t": iso(t), "probe": "mtls", "target": a.url, "local_serial": src.current().serial}
        try:
            with httpx.Client(verify=cc.for_peers(a.expect), timeout=a.timeout, trust_env=False) as c:
                resp = c.get(a.url)
                peer = peer_of(resp)
                # ok = bắt tay mTLS (hai chiều, đúng SPIFFE ID) thành công và có phản hồi HTTP
                r.update(ok=True, status=resp.status_code,
                         server_serial=peer.serial if peer else None,
                         server_not_after=iso(peer.not_after) if peer else None)
        except Exception as e:  # noqa: BLE001
            cause = e.__cause__ or e.__context__ or e
            ev = last[0] if isinstance(last[0], dict) else {}
            r.update(ok=False, status=None, error=type(e).__name__,
                     reason=ev.get("reason") or getattr(cause, "code", None) or getattr(cause, "reason", None)
                     or type(cause).__name__,
                     detail=(ev.get("detail") or f"{type(cause).__name__}: {cause}")[:200])
        r["ms"] = round((time.time() - t) * 1000, 1)
        out(r)
        stop.wait(max(0.0, a.interval - (time.time() - t)))


def run_wlapi(a) -> None:
    import jwt as pyjwt
    from spiffe import WorkloadApiClient

    sock = os.environ.get("SPIFFE_ENDPOINT_SOCKET", "unix:///spiffe-workload-api/spire-agent.sock")
    end = time.time() + a.max
    while not stop.is_set() and time.time() < end:
        t = time.time()
        r = {"t": iso(t), "probe": "wlapi", "aud": a.aud}
        c = None
        try:
            c = WorkloadApiClient(socket_path=sock, default_timeout=5)
            x = c.fetch_x509_svid()
            r.update(x509_serial=format(x.leaf.serial_number, "x"),
                     x509_not_after=iso(x.leaf.not_valid_after_utc.timestamp()))
            tok = c.fetch_jwt_svid(audience={a.aud}).token
            r.update(ok=True, jwt_exp=iso(float(pyjwt.decode(tok, options={"verify_signature": False})["exp"])))
            del tok
        except Exception as e:  # noqa: BLE001
            msg = str(e)
            r.update(ok=False, error=type(e).__name__,
                     reason="no_identity_issued" if "no identity issued" in msg.lower() else
                     "agent_unavailable" if "unavailable" in msg.lower() or "connect" in msg.lower() else
                     "jwt_not_issued_server_down" if "deadline" in msg.lower() else "error",
                     detail=msg[:200])
        finally:
            if c is not None and hasattr(c, "close"):
                try:
                    c.close()
                except Exception:  # noqa: BLE001
                    pass
        r["ms"] = round((time.time() - t) * 1000, 1)
        out(r)
        stop.wait(max(0.0, a.interval - (time.time() - t)))


def run_vault(a) -> None:
    import asyncio
    from trustkit import events
    events.set_sink(sys.stderr)
    from trustkit.source import WorkloadAPISource
    from trustkit.vault import VaultClient, VaultError

    src = WorkloadAPISource().start()
    src.wait(60)

    async def once() -> dict:
        v = VaultClient(a.addr, src, role=a.role)
        meta = {}
        try:   # header JWT (kid) và exp là dữ liệu công khai; token không được in
            import jwt as pyjwt
            tok = src.fetch_jwt_svid("vault")
            meta = {"jwt_kid": pyjwt.get_unverified_header(tok).get("kid"),
                    "jwt_exp": iso(float(pyjwt.decode(tok, options={"verify_signature": False})["exp"]))}
            del tok
        except Exception as e:  # noqa: BLE001
            meta = {"jwt_error": type(e).__name__}
        try:
            await v._login()
            return {"ok": True, "status": 200, **meta}
        except VaultError as e:
            msg = str(e)
            return {"ok": False, "status": e.status, "reason": "jwks_key_unknown" if "verify" in msg else e.code,
                    "detail": msg[:200], **meta}
        except Exception as e:  # noqa: BLE001
            m = str(e).lower()
            return {"ok": False, "status": None,
                    "reason": "no_fresh_jwt_svid" if "jwt" in m or "deadline" in m else type(e).__name__,
                    "detail": f"{type(e).__name__}: {e}"[:200], **meta}
        finally:
            try:
                await v.revoke_self()
                if v._client is not None:
                    await v._client.aclose()
            except Exception:  # noqa: BLE001
                pass

    end = time.time() + a.max
    while not stop.is_set() and time.time() < end:
        t = time.time()
        r = {"t": iso(t), "probe": "vault", "role": a.role, **asyncio.run(once())}
        r["ms"] = round((time.time() - t) * 1000, 1)
        out(r)
        stop.wait(max(0.0, a.interval - (time.time() - t)))


def main() -> None:
    p = argparse.ArgumentParser(prog="mon")
    sp = p.add_subparsers(dest="mode", required=True)
    m = sp.add_parser("mtls")
    m.add_argument("url")
    m.add_argument("expect")
    m.add_argument("--timeout", type=float, default=5)
    w = sp.add_parser("wlapi")
    w.add_argument("aud")
    v = sp.add_parser("vault")
    v.add_argument("role")
    v.add_argument("--addr", default="https://vault.security.svc:8200")
    for x in (m, w, v):
        x.add_argument("--interval", type=float, default=1.0)
        x.add_argument("--max", type=float, default=900)
    a = p.parse_args()
    threading.Thread(target=_watch_stdin, daemon=True).start()
    {"mtls": run_mtls, "wlapi": run_wlapi, "vault": run_vault}[a.mode](a)


if __name__ == "__main__":
    main()
