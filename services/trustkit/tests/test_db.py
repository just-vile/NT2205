"""GĐ5 — credential DB động (M14): xin từ Vault, đổi ở 2/3 lease, không vượt thời hạn token, xin lại khi lease bị
thu hồi sớm; mật khẩu không bao giờ xuất hiện trong log."""
import asyncio
import io
import json
import time

import psycopg
import pytest

from trustkit import events
from trustkit.db import DynamicDB


class FakeVault:
    def __init__(self, lease=900.0, token_left=600.0):
        self.lease, self.token_left, self.n = lease, token_left, 0
        self.token_expires_at = time.time() + token_left

    async def db_creds(self, role):
        self.n += 1
        return {"username": f"v-{role}-{self.n}", "password": f"S3cret-{self.n}-xyz", "lease_id": f"database/creds/{role}/{self.n}",
                "lease_duration": self.lease, "renewable": True}


class FakeSource:
    class S:
        bundle_pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"

    def current(self):
        return self.S()


class FakeConn:
    revoked: set = set()

    def __init__(self, user):
        self.user, self.closed, self.broken = user, False, False

    async def execute(self, q, *a):
        if self.user in FakeConn.revoked:
            self.broken = True
            raise psycopg.OperationalError("terminating connection due to administrator command")
        return self

    async def fetchone(self):
        return (self.user,)

    async def close(self):
        self.closed = True


@pytest.fixture
def logbuf():
    buf = io.StringIO()
    events.set_sink(buf)
    FakeConn.revoked = set()
    yield buf
    import sys
    events.set_sink(sys.stdout)


def make(vault, seen):
    async def connect(**kw):
        seen.append(kw)
        if kw["user"] in FakeConn.revoked:
            raise psycopg.OperationalError('password authentication failed for user "%s"' % kw["user"])
        return FakeConn(kw["user"])
    return DynamicDB(vault, FakeSource(), role="payment-svc", host="pg-rw.data.svc", connect=connect)


async def who(conn):
    return (await (await conn.execute("select current_user")).fetchone())[0]


def test_issue_verify_full_and_reuse(logbuf):
    v, seen = FakeVault(), []
    db = make(v, seen)
    assert asyncio.run(db.run(who)) == "v-payment-svc-1"
    kw = seen[0]
    assert kw["sslmode"] == "verify-full" and kw["host"] == "pg-rw.data.svc" and kw["sslrootcert"]
    assert kw["password"] == "S3cret-1-xyz" and v.n == 1
    ev = [json.loads(x) for x in logbuf.getvalue().splitlines()]
    issue = [e for e in ev if e["event"] == "db_credential"][0]
    assert issue["username"] == "v-payment-svc-1" and issue["lease_ttl_s"] == 900
    assert issue["effective_ttl_s"] <= 600                     # không vượt token Vault (600 s)
    assert "S3cret" not in logbuf.getvalue()


def test_refresh_at_two_thirds_new_user(logbuf):
    v, seen = FakeVault(lease=900, token_left=10_000), []
    db = make(v, seen)

    async def go():
        a = await db.run(who)
        db._refresh_at = time.time() - 1          # giả lập đã dùng 2/3 lease
        b = await db.run(who)
        return a, b
    a, b = asyncio.run(go())
    assert (a, b) == ("v-payment-svc-1", "v-payment-svc-2")
    ev = [json.loads(x) for x in logbuf.getvalue().splitlines() if '"db_credential"' in x]
    assert ev[1]["previous_username"] == "v-payment-svc-1" and ev[1]["reason"] == "refresh_at_2_3_ttl"


def test_revoked_lease_triggers_new_credentials(logbuf):
    v, seen = FakeVault(), []
    db = make(v, seen)

    async def go():
        a = await db.run(who)
        FakeConn.revoked.add(a)                   # Vault thu hồi lease: DROP ROLE + terminate
        return a, await db.run(who)
    a, b = asyncio.run(go())
    assert a != b and v.n == 2
    assert '"db_error"' in logbuf.getvalue()
    issued = [json.loads(x) for x in logbuf.getvalue().splitlines() if '"db_credential"' in x]
    assert issued[-1]["reason"] == "after_db_error" and issued[-1]["previous_username"] == a
