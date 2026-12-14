"""PostgreSQL với credential động từ Vault Database engine (GĐ5, M14, SR-03, SR-08).

  * Không có connection string / mật khẩu tĩnh: user + mật khẩu xin từ `database/creds/<service>` bằng token
    Vault (đăng nhập bằng JWT-SVID). Mỗi service một role DB với quyền tối thiểu (platform/postgres/shop.sql).
  * Lease ngắn (role: 15 phút, tối đa 1 giờ; không vượt quá thời hạn token Vault đã xin nó). Xin credential MỚI
    khi đã dùng 2/3 lease — mỗi thế hệ credential một user PostgreSQL khác; kết nối cũ đóng khi trả về pool.
    Vault thu hồi lease khi hết hạn: DROP ROLE + pg_terminate_backend (kết nối sống quá lease bị cắt).
  * TLS verify-full tới pg-rw.data.svc: chứng chỉ server do pki_int cấp, kiểm bằng trust bundle SPIFFE (Root
    offline) ghi vào memfd (root FS chỉ đọc, không ghi đĩa).
  * Kết nối hỏng / auth thất bại (lease bị thu hồi sớm) → bỏ credential, xin lại một lần rồi chạy lại.
"""
from __future__ import annotations

import asyncio
import contextlib
import os
import time

import psycopg

from . import events


class _CaFile:
    """Trust bundle PEM → memfd, đường dẫn /proc/self/fd/N cho libpq (sslrootcert)."""

    def __init__(self):
        self._pem: str | None = None
        self._fd: int | None = None

    def path(self, pem: str) -> str:
        if pem != self._pem:
            fd = os.memfd_create("nt2205-bundle", 0) if hasattr(os, "memfd_create") else None
            if fd is None:  # test ngoài Linux
                import tempfile
                f = tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False)
                f.write(pem)
                f.close()
                self._pem, self._path = pem, f.name
                return f.name
            os.write(fd, pem.encode())
            if self._fd is not None:
                with contextlib.suppress(OSError):
                    os.close(self._fd)
            self._fd, self._pem = fd, pem
            self._path = f"/proc/self/fd/{fd}"
        return self._path


class DynamicDB:
    def __init__(self, vault, source, *, role: str, host: str, port: int = 5432, dbname: str = "shop",
                 sslmode: str = "verify-full", app: str = "nt2205", pool_size: int = 4, refresh_frac: float = 2 / 3,
                 connect=None):
        self.vault, self.source, self.role = vault, source, role
        self.host, self.port, self.dbname, self.sslmode, self.app = host, port, dbname, sslmode, app
        self.refresh_frac = refresh_frac
        self._connect = connect or psycopg.AsyncConnection.connect
        self._creds: dict | None = None
        self._gen = 0
        self._refresh_at = 0.0
        self._invalid = False      # credential hiện tại hỏng (kết nối/xác thực lỗi): xin mới ở lần dùng sau
        self._idle: list[tuple[int, psycopg.AsyncConnection]] = []
        self._sem = asyncio.Semaphore(pool_size)
        self._lock = asyncio.Lock()
        self._ca = _CaFile()
        self.issued = 0

    async def _ensure_creds(self, force: bool = False) -> tuple[int, dict]:
        async with self._lock:
            if force or self._invalid or self._creds is None or time.time() >= self._refresh_at:
                old, invalid = self._creds, self._invalid
                c = await self.vault.db_creds(self.role)
                now = time.time()
                # lease không được sống quá token đã xin nó (Vault thu hồi lease con khi token hết hạn)
                life = min(c["lease_duration"], max(self.vault.token_expires_at - now, 0) or c["lease_duration"])
                self._creds, self._gen, self._invalid = c, self._gen + 1, False
                self._refresh_at = now + max(life * self.refresh_frac, 5)
                self.issued += 1
                events.emit("db_credential", op="issue", role=self.role, username=c["username"],
                            lease_id=c["lease_id"], lease_ttl_s=c["lease_duration"], effective_ttl_s=round(life),
                            vault_token_ttl_left_s=round(self.vault.token_expires_at - now), generation=self._gen,
                            previous_username=old["username"] if old else None, reason="forced" if force else
                            "after_db_error" if invalid else ("first" if old is None else "refresh_at_2_3_ttl"))
            return self._gen, self._creds

    async def _new_conn(self, creds: dict) -> psycopg.AsyncConnection:
        return await self._connect(host=self.host, port=self.port, dbname=self.dbname, user=creds["username"],
                                   password=creds["password"], sslmode=self.sslmode,
                                   sslrootcert=self._ca.path(self.source.current().bundle_pem),
                                   connect_timeout=5, application_name=self.app, autocommit=True)

    @contextlib.asynccontextmanager
    async def connection(self):
        async with self._sem:
            conn, gen = await self._acquire()
            ok = False
            try:
                yield conn
                ok = True
            finally:
                await self._release(gen, conn, ok)

    async def _acquire(self, force: bool = False):
        gen, creds = await self._ensure_creds(force)
        while self._idle:
            g, c = self._idle.pop()
            if g == gen and not c.closed:
                return c, g
            with contextlib.suppress(Exception):
                await c.close()
        return await self._new_conn(creds), gen

    async def _release(self, gen: int, conn, ok: bool) -> None:
        if ok and gen == self._gen and not conn.closed and not conn.broken:
            self._idle.append((gen, conn))
        else:
            with contextlib.suppress(Exception):
                await conn.close()

    async def run(self, fn):
        """fn(conn) → kết quả. Thử lại MỘT lần với credential mới nếu kết nối/xác thực hỏng."""
        for attempt in (1, 2):
            try:
                async with self.connection() as conn:
                    return await fn(conn)
            except (psycopg.OperationalError, psycopg.InterfaceError) as e:
                events.emit("db_error", role=self.role, attempt=attempt, error=type(e).__name__,
                            detail=str(e).splitlines()[0][:200] if str(e) else "")
                if attempt == 2:
                    raise
                async with self._lock:
                    self._invalid = True   # xin credential mới (user cũ có thể đã bị Vault DROP); giữ tên cũ để log
                for _, c in self._idle:
                    with contextlib.suppress(Exception):
                        await c.close()
                self._idle.clear()

    async def close(self) -> None:
        for _, c in self._idle:
            with contextlib.suppress(Exception):
                await c.close()
        self._idle.clear()
