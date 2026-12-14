"""GĐ5 — audit chống sửa (M12, CR-12): JCS (RFC 8785), chuỗi băm, điểm neo Ed25519, phát hiện sửa/xóa/chèn."""
import asyncio
import base64
import copy
import io
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from trustkit import audit, events
from trustkit.anchor import Anchorer

SID = "spiffe://nt2205.lab/ns/shop/sa/payment-svc"


# ------------------------------------------------------------------ JCS
@pytest.mark.parametrize("x,want", [
    (333333333.33333329, "333333333.3333333"), (1e30, "1e+30"), (4.50, "4.5"), (2e-3, "0.002"),
    (0.000000000000000000000000001, "1e-27"), (-0.0, "0"), (0.0, "0"), (1e21, "1e+21"),
    (1e20, "100000000000000000000"), (0.000001, "0.000001"), (1e-7, "1e-7"), (-1.5, "-1.5"),
    (5e-324, "5e-324"), (1.7976931348623157e308, "1.7976931348623157e+308"), (123.0, "123"),
    (12.5, "12.5"), (9007199254740992.0, "9007199254740992"), (0.1 + 0.2, "0.30000000000000004"),
    (True, "true"), (7, "7"), (-42, "-42"),
])
def test_jcs_numbers_es6(x, want):
    assert audit.jcs(x).decode() == want


def test_jcs_rfc8785_example():
    v = {"numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
         "string": "".join(map(chr, [0x20AC, 0x24, 0x0F, 0x0A, 0x41, 0x27, 0x42, 0x22, 0x5C, 0x5C, 0x22, 0x2F])),
         "literals": [None, True, False]}
    want = '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],' \
           '"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}'
    assert audit.jcs(v).decode() == want


def test_jcs_key_order_utf16():
    v = {"€": 1, "\r": 2, "דּ": 3, "1": 4, "\U0001F600": 5, "\u0080": 6, "ö": 7}
    keys = [k for k in json.loads(audit.jcs(v))]
    assert keys == ["\r", "1", "\u0080", "ö", "€", "\U0001F600", "דּ"]


def test_jcs_rejects_nan():
    with pytest.raises(ValueError):
        audit.jcs(float("nan"))


# ------------------------------------------------------------------ chuỗi
def make_chain(n=10, sid=SID, boot="b" * 32):
    c = audit.Chain(sid, boot)
    out = []
    for i in range(n):
        rec = {"ts": f"2027-01-1{i % 10}T00:00:00.000Z", "event": "authz", "service": "payment-svc",
               "spiffe_id": sid, "decision": "allow" if i % 2 else "deny", "pdp_ms": 1.25 * i,
               "detail": "tiếng Việt €", "resource": {"service": "payment-svc", "type": "payments"}}
        out.append(c.seal(rec))
    return c, out


def roundtrip(lines):
    """Như đi qua stdout → Loki → parse lại."""
    return [json.loads(json.dumps(r, ensure_ascii=False)) for r in lines]


def test_chain_genesis_and_links():
    c, lines = make_chain(5)
    assert lines[0]["prev_hash"] == audit.genesis(SID, c.boot_id)
    for a, b in zip(lines, lines[1:]):
        assert b["prev_hash"] == a["hash"] and b["seq"] == a["seq"] + 1
    [rep] = audit.verify_chain(roundtrip(lines))
    assert rep.ok and rep.records == 5 and rep.last_seq == 5


def test_chain_detects_modification():
    _, lines = make_chain(10)
    t = roundtrip(lines)
    t[4]["decision"] = "allow" if t[4]["decision"] == "deny" else "deny"
    [rep] = audit.verify_chain(t)
    assert not rep.ok and rep.errors[0] == {"code": "hash_mismatch", "seq": 5, "event": "authz"}


def test_chain_detects_modification_with_recomputed_hash():
    """Kẻ sửa tính lại hash của bản ghi đã sửa: bản ghi KẾ TIẾP không còn nối được."""
    _, lines = make_chain(10)
    t = roundtrip(lines)
    t[4]["decision"] = "tampered"
    t[4]["hash"] = audit.link(t[4]["prev_hash"], {k: v for k, v in t[4].items() if k != "hash"})
    [rep] = audit.verify_chain(t)
    assert [e["code"] for e in rep.errors] == ["prev_hash_mismatch"] and rep.errors[0]["seq"] == 6


def test_chain_detects_deletion_insertion_reorder():
    _, lines = make_chain(10)
    t = roundtrip(lines)
    del t[3]
    [rep] = audit.verify_chain(t)
    assert {e["code"] for e in rep.errors} == {"seq_gap", "prev_hash_mismatch"}

    t = roundtrip(lines)
    fake = copy.deepcopy(t[2])
    fake["decision"] = "inserted"
    t.insert(3, fake)                                    # cùng seq → trùng
    [rep] = audit.verify_chain(t)
    assert any(e["code"] == "seq_duplicate" for e in rep.errors)

    t = roundtrip(lines)
    t[2]["seq"], t[3]["seq"] = t[3]["seq"], t[2]["seq"]   # đổi thứ tự (sửa seq)
    [rep] = audit.verify_chain(t)
    assert not rep.ok


def test_chain_groups_by_service_and_boot():
    _, a = make_chain(3, boot="a" * 32)
    _, b = make_chain(4, boot="c" * 32)
    _, c = make_chain(2, sid="spiffe://nt2205.lab/ns/shop/sa/report-svc")
    reps = audit.verify_chain(roundtrip(a + b + c))
    assert sorted((r.records, r.ok) for r in reps) == [(2, True), (3, True), (4, True)]


def test_chain_genesis_binds_identity():
    """Chuỗi của report-svc gắn nhãn spiffe_id payment-svc → genesis sai (không mạo danh được chuỗi khác)."""
    _, lines = make_chain(3, sid="spiffe://nt2205.lab/ns/shop/sa/report-svc")
    t = roundtrip(lines)
    for r in t:
        r["spiffe_id"] = SID
    [rep] = audit.verify_chain(t)
    assert rep.errors[0]["code"] == "genesis_mismatch"


# ------------------------------------------------------------------ điểm neo
class FakeTransitEd25519:
    def __init__(self):
        self.keys = {1: Ed25519PrivateKey.generate()}
        self.calls = 0

    async def sign(self, key, data):
        self.calls += 1
        v = max(self.keys)
        return v, base64.b64encode(self.keys[v].sign(data)).decode()

    def pubkeys(self, name):
        return {name: {str(v): base64.b64encode(k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()
                       for v, k in self.keys.items()}}


@pytest.fixture
def captured():
    buf = io.StringIO()
    events.set_sink(buf)
    events.enable_audit(SID, lambda: "serial-1", boot_id="f" * 32)
    yield buf
    events.reset_audit()
    import sys
    events.set_sink(sys.stdout)


def lines_of(buf):
    return [json.loads(x) for x in buf.getvalue().splitlines()]


def test_events_are_chained_with_identity(captured):
    events.emit("authz", decision="deny", reason="caller_not_permitted", caller="spiffe://x/y")
    events.emit("authz", decision="allow", spiffe_id="spiffe://attacker/override")  # kw không ghi đè danh tính
    ls = lines_of(captured)
    assert [x["seq"] for x in ls] == [1, 2] and all(x["spiffe_id"] == SID for x in ls)
    assert ls[0]["svid_serial"] == "serial-1"
    [rep] = audit.verify_chain(ls)
    assert rep.ok


def test_anchor_signed_and_verified(captured):
    t = FakeTransitEd25519()
    a = Anchorer(t.sign, "audit-anchor-payment-svc", every=3, interval_s=3600)
    for i in range(5):
        events.emit("authz", decision="allow", i=i)
    assert asyncio.run(a.anchor_now("test"))
    events.emit("authz", decision="deny", i=99)
    ls = lines_of(captured)
    anc = [x for x in ls if x["event"] == "audit_anchor"][0]
    assert anc["anchor_seq"] == 5 and anc["key_version"] == 1 and anc["records_covered"] == 5
    [rep] = audit.verify_chain(ls, t.pubkeys("audit-anchor-payment-svc"))
    assert rep.ok and rep.anchors_valid == 1 and rep.last_anchored_seq == 5 and rep.unanchored_tail == 2
    # sau điểm neo có 1 bản ghi mới (i=99) → neo tiếp được; ngay sau đó không còn gì mới → không neo
    assert asyncio.run(a.anchor_now("again"))
    assert not asyncio.run(a.anchor_now("again"))
    [rep] = audit.verify_chain(lines_of(captured), t.pubkeys("audit-anchor-payment-svc"))
    assert rep.ok and rep.anchors_valid == 2 and rep.unanchored_tail == 1


def test_anchor_detects_truncation_and_forged_signature(captured):
    t = FakeTransitEd25519()
    a = Anchorer(t.sign, "audit-anchor-payment-svc")
    for i in range(6):
        events.emit("authz", i=i)
    asyncio.run(a.anchor_now("test"))
    ls = lines_of(captured)
    keys = t.pubkeys("audit-anchor-payment-svc")
    # cắt bản ghi được neo (seq 6) cùng mọi thứ sau nó trừ điểm neo → điểm neo trỏ vào bản ghi không còn
    trunc = [x for x in ls if x["seq"] < 6 or x["event"] == "audit_anchor"]
    [rep] = audit.verify_chain(trunc, keys)
    assert any(e["code"] == "anchor_target_missing" for e in rep.errors)
    # kẻ sửa log viết lại toàn bộ chuỗi rồi tự "neo" — không có khóa Transit → chữ ký sai
    forged = roundtrip(ls)
    forged[-1]["signature"] = base64.b64encode(Ed25519PrivateKey.generate().sign(b"x")).decode()
    forged[-1]["hash"] = audit.link(forged[-1]["prev_hash"], {k: v for k, v in forged[-1].items() if k != "hash"})
    [rep] = audit.verify_chain(forged, keys)
    assert [e["code"] for e in rep.errors] == ["anchor_signature_invalid"]
    # khóa không rõ phiên bản
    [rep] = audit.verify_chain(ls, {"audit-anchor-payment-svc": {"9": "AAAA"}})
    assert rep.errors[0]["code"] == "anchor_key_unknown"


def test_anchor_vault_error_does_not_block(captured):
    async def boom(key, data):
        raise RuntimeError("vault sealed")
    a = Anchorer(boom, "audit-anchor-payment-svc")
    events.emit("authz", i=1)
    assert asyncio.run(a.anchor_now("test")) is False
    ls = lines_of(captured)
    assert ls[-1]["event"] == "audit_anchor_error"
    [rep] = audit.verify_chain(ls)
    assert rep.ok and rep.anchors == 0
