"""PEP → PDP (OPA). Track E, SR-07.

Mỗi request nghiệp vụ, SAU khi đã xác thực bên gọi, service hỏi OPA bằng `POST /` (quyết định mặc định
/system/main = data.nt2205.authz.decision, xem policies/nt2205/main.rego) với input
{caller_spiffe_id, subject, actor, resource, action, tenant, context} và nhận
{allow, reason, policy_version, rule[, granted_scopes]}.

FAIL-CLOSED (AT-09): chỉ cho phép khi OPA trả HTTP 200 với JSON hợp lệ có `allow` đúng là `true` (bool) và
`policy_version` là chuỗi không rỗng. Mọi trường hợp khác → từ chối, với mã lý do riêng:
  pdp_timeout        hết thời gian (mặc định 1 s) — OPA treo / mạng bị chặn
  pdp_unavailable    không kết nối được (OPA tắt, không có endpoint)
  pdp_tls_untrusted  chứng chỉ server không chain về bundle nt2205.lab hoặc sai tên (PDP giả)
  pdp_no_decision    404: policy chưa nạp / quyết định undefined
  pdp_http_<code>    mã HTTP khác
  pdp_malformed      body không phải JSON object hợp lệ / thiếu trường
Không cache quyết định: tắt OPA thì request kế tiếp bị từ chối ngay.
"""
from __future__ import annotations

import json
import ssl
import time
from dataclasses import dataclass, field

import httpx

from .servers import ServerTLS


@dataclass(frozen=True)
class Decision:
    allow: bool
    reason: str
    policy_version: str | None
    rule: str | None = None
    granted_scopes: tuple = field(default=())
    ms: float = 0.0
    detail: str = ""

    @property
    def pdp_failure(self) -> bool:
        return self.reason.startswith("pdp_")


def _deny(reason: str, t0: float, detail: str = "") -> Decision:
    return Decision(False, reason, None, ms=round((time.perf_counter() - t0) * 1000, 2), detail=detail[:200])


class PDP:
    def __init__(self, url: str, *, tls: ServerTLS | None = None, verify: ssl.SSLContext | bool | None = None,
                 timeout: float = 1.0):
        self.url = url
        self.tls = tls
        self.verify = verify
        self.timeout = timeout
        self._client: httpx.AsyncClient | None = None
        self._ctx = None

    def _http(self) -> httpx.AsyncClient:
        ctx = self.tls.context() if self.tls is not None else self.verify
        if self._client is None or ctx is not self._ctx:
            # client cũ không đóng tại chỗ: request khác có thể đang dùng; GC thu khi hết tham chiếu
            self._client = httpx.AsyncClient(verify=ctx if ctx is not None else True, trust_env=False,
                                             timeout=httpx.Timeout(self.timeout), http2=False)
            self._ctx = ctx
        return self._client

    async def decide(self, inp: dict) -> Decision:
        t0 = time.perf_counter()
        try:
            r = await self._http().post(self.url, content=json.dumps(inp, separators=(",", ":")),
                                        headers={"content-type": "application/json"})
        except httpx.TimeoutException as e:
            return _deny("pdp_timeout", t0, f"{type(e).__name__}: {e}")
        except (httpx.HTTPError, ssl.SSLError, OSError) as e:
            text = f"{e} {e.__cause__ or ''} {e.__context__ or ''}"
            code = "pdp_tls_untrusted" if ("CERTIFICATE_VERIFY_FAILED" in text or "certificate verify" in text
                                          or "Hostname mismatch" in text) else "pdp_unavailable"
            return _deny(code, t0, f"{type(e).__name__}: {text}")
        except Exception as e:  # noqa: BLE001 — mọi lỗi lạ cũng là từ chối
            return _deny("pdp_error", t0, f"{type(e).__name__}: {e}")
        if r.status_code == 404:
            return _deny("pdp_no_decision", t0, r.text[:120])
        if r.status_code != 200:
            return _deny(f"pdp_http_{r.status_code}", t0, r.text[:120])
        try:
            body = r.json()
        except ValueError:
            return _deny("pdp_malformed", t0, "not JSON")
        if not isinstance(body, dict):
            return _deny("pdp_malformed", t0, "not an object")
        allow, reason, ver = body.get("allow"), body.get("reason"), body.get("policy_version")
        if not isinstance(allow, bool) or not isinstance(reason, str) or not isinstance(ver, str) or not ver:
            return _deny("pdp_malformed", t0, json.dumps(body)[:120])
        gs = body.get("granted_scopes") or []
        if not isinstance(gs, list) or not all(isinstance(s, str) for s in gs):
            return _deny("pdp_malformed", t0, "granted_scopes")
        ms = round((time.perf_counter() - t0) * 1000, 2)
        if allow is not True:
            return Decision(False, reason or "denied", ver, body.get("rule"), (), ms)
        return Decision(True, reason, ver, body.get("rule"), tuple(gs), ms)
