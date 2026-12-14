"""Baseline P0 — "API key tĩnh + tin theo IP" (đối chứng cho kiến trúc service identity).

Một image, ba service chọn bằng biến SERVICE = order | payment | report.
Các điểm yếu dưới đây là CỐ Ý, để GĐ6 đo và so sánh với kiến trúc mới (SPIFFE/mTLS/OPA/Vault):

  W1  Một API key tĩnh dùng chung cho mọi service (biến môi trường API_KEY). Ai đọc được env/manifest
      của bất kỳ pod nào là giả được mọi service; không phân biệt bên gọi (không có danh tính riêng).
  W2  payment-svc tin theo IP: request từ dải IP nội bộ (TRUSTED_CIDRS, mặc định mạng pod 10.42.0.0/16)
      được coi là "service nội bộ". Pod rogue cùng cụm có IP thuộc dải này.
  W3  Connection string DB tĩnh (DATABASE_URL, một user p0_app dùng chung, quyền owner) trong biến môi trường.
  W4  Không có ngữ cảnh người dùng/ủy quyền: payment-svc không biết request nhân danh ai.
  W5  Số thẻ lưu plaintext trong bảng payments (không envelope encryption).
  W6  Không phân quyền theo bên gọi: report-svc cũng gọi được POST /payments.
  W7  HTTP thuần giữa các service (không TLS); chỉ kết nối DB dùng TLS (sslmode=require, không kiểm CA).
"""
from __future__ import annotations

import hmac
import ipaddress
import json
import logging
import os
import sys
import time
import uuid
from contextlib import asynccontextmanager

import httpx
import psycopg
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

SERVICE = os.environ.get("SERVICE", "order")
API_KEY = os.environ["API_KEY"]                      # W1
DATABASE_URL = os.environ["DATABASE_URL"]            # W3
TRUSTED_CIDRS = [ipaddress.ip_network(c.strip()) for c in os.environ.get("TRUSTED_CIDRS", "10.42.0.0/16").split(",")]
PAYMENT_URL = os.environ.get("PAYMENT_URL", "http://payment-svc.p0.svc:8080")

logging.basicConfig(level=logging.INFO, stream=sys.stdout, format="%(message)s")
log = logging.getLogger(SERVICE)


def audit(**fields) -> None:
    """Log JSON một dòng (Alloy → Loki). Không có chuỗi băm ở P0."""
    log.info(json.dumps({"ts": time.time(), "service": f"{SERVICE}-svc", "baseline": "P0", **fields}))


SCHEMA = """
CREATE TABLE IF NOT EXISTS orders (
  id UUID PRIMARY KEY, customer TEXT NOT NULL, item TEXT NOT NULL, amount NUMERIC(12,2) NOT NULL,
  status TEXT NOT NULL, payment_id UUID, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS payments (
  id UUID PRIMARY KEY, order_id UUID NOT NULL, amount NUMERIC(12,2) NOT NULL,
  card_number TEXT NOT NULL,            -- W5: plaintext
  caller_ip TEXT NOT NULL,              -- "danh tính" duy nhất mà P0 biết về bên gọi
  created_at TIMESTAMPTZ NOT NULL DEFAULT now());
"""


def db() -> psycopg.Connection:
    return psycopg.connect(DATABASE_URL, autocommit=True, connect_timeout=5)


@asynccontextmanager
async def lifespan(_: FastAPI):
    for attempt in range(30):
        try:
            with db() as c:
                c.execute(SCHEMA)
            break
        except psycopg.OperationalError as e:
            audit(event="db_wait", attempt=attempt, error=str(e).splitlines()[0])
            time.sleep(2)
    audit(event="start", trusted_cidrs=[str(c) for c in TRUSTED_CIDRS])
    yield


app = FastAPI(title=f"p0-{SERVICE}-svc", lifespan=lifespan)


@app.get("/healthz")
def healthz():
    return {"ok": True, "service": f"{SERVICE}-svc"}


def check_internal_caller(request: Request) -> str:
    """W1 + W2: chấp nhận nếu IP nguồn thuộc dải nội bộ VÀ có API key dùng chung."""
    ip = request.client.host if request.client else "0.0.0.0"
    addr = ipaddress.ip_address(ip)
    if not any(addr in net for net in TRUSTED_CIDRS):
        audit(event="deny", reason="ip_not_trusted", caller_ip=ip, path=request.url.path)
        raise HTTPException(403, "caller IP not in trusted range")
    if not hmac.compare_digest(request.headers.get("x-api-key", ""), API_KEY):
        audit(event="deny", reason="bad_api_key", caller_ip=ip, path=request.url.path)
        raise HTTPException(401, "invalid API key")
    return ip


# ------------------------------------------------------------------ order-svc
class OrderIn(BaseModel):
    customer: str = Field(min_length=1, max_length=64)
    item: str = Field(min_length=1, max_length=128)
    amount: float = Field(gt=0, le=1_000_000)
    card_number: str = Field(pattern=r"^[0-9]{12,19}$")


if SERVICE == "order":

    @app.post("/orders", status_code=201)
    def create_order(o: OrderIn):
        oid = uuid.uuid4()
        with db() as c:
            c.execute("INSERT INTO orders (id, customer, item, amount, status) VALUES (%s,%s,%s,%s,'pending')",
                      (oid, o.customer, o.item, o.amount))
        # Gọi payment-svc: "xác thực" bằng API key dùng chung, kênh HTTP thuần (W1, W7).
        r = httpx.post(f"{PAYMENT_URL}/payments", headers={"x-api-key": API_KEY}, timeout=10,
                       json={"order_id": str(oid), "amount": o.amount, "card_number": o.card_number})
        status = "paid" if r.status_code == 201 else "payment_failed"
        pid = r.json().get("payment_id") if r.status_code == 201 else None
        with db() as c:
            c.execute("UPDATE orders SET status=%s, payment_id=%s WHERE id=%s", (status, pid, oid))
        audit(event="order", order_id=str(oid), customer=o.customer, status=status, payment_status=r.status_code)
        if status != "paid":
            raise HTTPException(502, f"payment failed: {r.status_code} {r.text[:200]}")
        return {"order_id": str(oid), "status": status, "payment_id": pid}

    @app.get("/orders/{oid}")
    def get_order(oid: uuid.UUID):
        with db() as c:
            row = c.execute("SELECT id, customer, item, amount, status, payment_id FROM orders WHERE id=%s",
                            (oid,)).fetchone()
        if not row:
            raise HTTPException(404)
        return dict(zip(["order_id", "customer", "item", "amount", "status", "payment_id"], map(str, row)))


# ------------------------------------------------------------------ payment-svc
class PaymentIn(BaseModel):
    order_id: uuid.UUID
    amount: float = Field(gt=0, le=1_000_000)
    card_number: str = Field(pattern=r"^[0-9]{12,19}$")


if SERVICE == "payment":

    @app.post("/payments", status_code=201)
    def create_payment(p: PaymentIn, request: Request):
        ip = check_internal_caller(request)   # không biết bên gọi là service nào, nhân danh ai (W4, W6)
        pid = uuid.uuid4()
        with db() as c:
            c.execute("INSERT INTO payments (id, order_id, amount, card_number, caller_ip) VALUES (%s,%s,%s,%s,%s)",
                      (pid, p.order_id, p.amount, p.card_number, ip))   # W5
        audit(event="allow", action="payments:create", payment_id=str(pid), caller_ip=ip)
        return {"payment_id": str(pid)}

    @app.get("/payments/{pid}")
    def get_payment(pid: uuid.UUID, request: Request):
        ip = check_internal_caller(request)
        with db() as c:
            row = c.execute("SELECT id, order_id, amount, card_number, caller_ip FROM payments WHERE id=%s",
                            (pid,)).fetchone()
        if not row:
            raise HTTPException(404)
        audit(event="allow", action="payments:read", payment_id=str(pid), caller_ip=ip)
        return dict(zip(["payment_id", "order_id", "amount", "card_number", "caller_ip"], map(str, row)))


# ------------------------------------------------------------------ report-svc
if SERVICE == "report":

    @app.get("/report")
    def report():
        # Cùng user DB p0_app (W3): report-svc về kỹ thuật đọc được cả card_number.
        with db() as c:
            n_orders, n_paid = c.execute(
                "SELECT count(*), count(*) FILTER (WHERE status='paid') FROM orders").fetchone()
            n_pay, total = c.execute("SELECT count(*), coalesce(sum(amount),0) FROM payments").fetchone()
        return {"orders": n_orders, "paid": n_paid, "payments": n_pay, "total_amount": float(total)}
