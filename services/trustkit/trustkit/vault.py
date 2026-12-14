"""Vault client tối giản cho workload (GĐ4: sts; GĐ5: mọi service).

Đăng nhập bằng JWT-SVID (aud = "vault") qua auth/jwt — không có secret tĩnh nào trong pod (SR-03). Vault
kiểm chữ ký JWT-SVID bằng JWKS của SPIRE OIDC Discovery và ràng buộc role với đúng `sub` = SPIFFE ID
(`bound_subject`). Role = tên service; policy của role chỉ có đúng các đường dẫn service đó cần (vault/policies).
Token Vault giữ trong RAM, đăng nhập lại khi còn < 1/3 thời hạn hoặc khi Vault trả 403; khi tắt thì tự thu hồi
(`auth/token/revoke-self`) — mọi lease con (credential DB động) bị thu hồi theo.

TLS tới Vault: chứng chỉ pki_int, kiểm bằng trust bundle + tên DNS (servers.ServerTLS), chỉ TLS 1.3.
Transit (khóa không xuất được, ứng dụng chỉ gửi dữ liệu và nhận kết quả):
  * sign_jws      — ES256 cho token ủy quyền (sts-signing, GĐ4)
  * sign_ed25519  — điểm neo audit (audit-anchor-<service>, GĐ5)
  * encrypt / decrypt / rewrap — bọc DEK bằng payments-kek (derived: HKDF-SHA256 theo `context`, GĐ5)
Database: creds(role) — user PostgreSQL động có lease (GĐ5).
"""
from __future__ import annotations

import asyncio
import base64
import time

import httpx

from . import events
from .servers import ServerTLS


class VaultError(RuntimeError):
    def __init__(self, status: int, msg: str):
        super().__init__(f"vault {status}: {msg}")
        self.status = status
        self.msg = msg

    @property
    def code(self) -> str:
        """Mã ổn định cho log/test."""
        m = self.msg.lower()
        if self.status == 403 or "permission denied" in m:
            return "vault_permission_denied"
        if "message authentication failed" in m:
            return "vault_cipher_auth_failed"
        if "disallowed by policy" in m or "too old" in m:
            return "vault_key_version_disallowed"
        if self.status == 400 and ("bound" in m or "audience" in m or "claim" in m or "role" in m):
            return "vault_login_rejected"
        if self.status == 503:
            return "vault_sealed_or_unavailable"
        return f"vault_http_{self.status}"


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


class VaultClient:
    def __init__(self, addr: str, source, *, role: str, auth_path: str = "jwt", audience: str = "vault",
                 tls: ServerTLS | None = None, timeout: float = 5.0):
        self.addr = addr.rstrip("/")
        self.source, self.role, self.auth_path, self.audience = source, role, auth_path, audience
        self.tls = tls or ServerTLS(source)
        self.timeout = timeout
        self._token: str | None = None
        self._renew_at = 0.0
        self.token_expires_at = 0.0
        self.accessor: str | None = None
        self._lock = asyncio.Lock()
        self._client: httpx.AsyncClient | None = None
        self._ctx = None
        self.logins = 0

    def _http(self) -> httpx.AsyncClient:
        ctx = self.tls.context()
        if self._client is None or ctx is not self._ctx:
            self._client = httpx.AsyncClient(base_url=self.addr, verify=ctx, trust_env=False,
                                             timeout=httpx.Timeout(self.timeout))
            self._ctx = ctx
        return self._client

    async def _login(self) -> None:
        jwt_svid = self.source.fetch_jwt_svid(self.audience)
        r = await self._http().post(f"/v1/auth/{self.auth_path}/login", json={"role": self.role, "jwt": jwt_svid})
        if r.status_code != 200:
            events.emit("vault_login", role=self.role, decision="deny", status=r.status_code,
                        detail=r.text[:200])
            raise VaultError(r.status_code, f"login: {r.text[:200]}")
        auth = r.json()["auth"]
        ttl = float(auth.get("lease_duration") or 0)
        now = time.time()
        self._token = auth["client_token"]
        self._renew_at = now + max(ttl * 2 / 3, 5)
        self.token_expires_at = now + ttl
        self.accessor = auth.get("accessor")
        self.logins += 1
        events.emit("vault_login", role=self.role, decision="allow", policies=auth.get("policies"), ttl_s=ttl,
                    accessor=auth.get("accessor"), login_no=self.logins)

    async def token(self) -> str:
        async with self._lock:
            if self._token is None or time.time() >= self._renew_at:
                await self._login()
            return self._token

    async def request(self, method: str, path: str, json=None) -> dict:
        for attempt in (1, 2):
            tok = await self.token()
            r = await self._http().request(method, f"/v1/{path.lstrip('/')}", json=json,
                                           headers={"X-Vault-Token": tok})
            if r.status_code == 403 and attempt == 1:  # token hết hạn/bị thu hồi → đăng nhập lại một lần
                async with self._lock:
                    self._token = None
                continue
            if r.status_code >= 300:
                try:
                    msg = "; ".join(r.json().get("errors") or []) or r.text
                except ValueError:
                    msg = r.text
                raise VaultError(r.status_code, msg[:300])
            return r.json() if r.content else {}
        raise VaultError(403, "permission denied (after re-login)")

    async def revoke_self(self) -> bool:
        """Thu hồi token hiện tại (và mọi lease con). Gọi khi tắt service."""
        if self._token is None:
            return False
        try:
            r = await self._http().post("/v1/auth/token/revoke-self", headers={"X-Vault-Token": self._token})
            ok = r.status_code in (200, 204)
        except (httpx.HTTPError, OSError):
            ok = False
        events.emit("vault_token_revoked", role=self.role, accessor=self.accessor, ok=ok)
        self._token = None
        return ok

    # ---- Transit: chữ ký
    async def key_info(self, key: str) -> dict:
        return (await self.request("GET", f"transit/keys/{key}"))["data"]

    async def sign_jws(self, key: str, signing_input: bytes, key_version: int) -> tuple[int, str]:
        """Ký ECDSA P-256 SHA-256, chữ ký dạng JWS (base64url của r‖s). Trả (version, chữ ký)."""
        d = await self.request("POST", f"transit/sign/{key}", json={
            "input": _b64(signing_input), "hash_algorithm": "sha2-256",
            "marshaling_algorithm": "jws", "key_version": key_version})
        sig = d["data"]["signature"]  # vault:v<N>:<base64url r||s>
        _, ver, value = sig.split(":", 2)
        return int(ver.lstrip("v")), value

    async def sign_ed25519(self, key: str, data: bytes) -> tuple[int, str]:
        """Ed25519 (khóa không xuất được). Trả (version, chữ ký base64 chuẩn 64 byte)."""
        d = await self.request("POST", f"transit/sign/{key}", json={"input": _b64(data)})
        _, ver, value = d["data"]["signature"].split(":", 2)  # vault:v<N>:<base64>
        return int(ver.lstrip("v")), value

    # ---- Transit: bọc khóa (derived key — `context` bắt buộc, khóa con HKDF-SHA256 theo context)
    async def encrypt(self, key: str, plaintext: bytes, context: bytes) -> tuple[str, int]:
        d = await self.request("POST", f"transit/encrypt/{key}",
                               json={"plaintext": _b64(plaintext), "context": _b64(context)})
        ct = d["data"]["ciphertext"]
        return ct, int(d["data"].get("key_version") or ct.split(":")[1].lstrip("v"))

    async def decrypt(self, key: str, ciphertext: str, context: bytes) -> bytes:
        d = await self.request("POST", f"transit/decrypt/{key}",
                               json={"ciphertext": ciphertext, "context": _b64(context)})
        return base64.b64decode(d["data"]["plaintext"])

    async def rewrap_batch(self, key: str, items: list[tuple[str, bytes]]) -> list[tuple[str | None, str | None]]:
        """Bọc lại bằng phiên bản KEK mới nhất, DEK không ra khỏi Vault. Trả [(ciphertext mới | None, lỗi | None)]."""
        d = await self.request("POST", f"transit/rewrap/{key}", json={
            "batch_input": [{"ciphertext": c, "context": _b64(ctx)} for c, ctx in items]})
        return [(x.get("ciphertext"), x.get("error") or None) for x in d["data"]["batch_results"]]

    # ---- Database engine
    async def db_creds(self, role: str) -> dict:
        d = await self.request("GET", f"database/creds/{role}")
        return {"username": d["data"]["username"], "password": d["data"]["password"],
                "lease_id": d.get("lease_id"), "lease_duration": float(d.get("lease_duration") or 0),
                "renewable": d.get("renewable")}
