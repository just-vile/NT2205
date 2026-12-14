"""Audit chống sửa (GĐ5, M12, CR-12): chuỗi băm SHA-256 trên mọi sự kiện JSON + điểm neo ký Ed25519.

Mỗi tiến trình service giữ MỘT chuỗi (khởi tạo lại khi pod khởi động: `boot_id` 128 bit ngẫu nhiên):

    h_0 = SHA-256("nt2205-audit-v1" 0x00 spiffe_id 0x00 boot_id)
    rec_i = {…sự kiện…, "boot_id", "seq": i, "prev_hash": hex(h_{i-1})}
    h_i = SHA-256(h_{i-1} ‖ JCS(rec_i))           # JCS = RFC 8785, rec_i chưa có trường "hash"
    dòng log = rec_i + {"hash": hex(h_i)}

Điểm neo (sự kiện `audit_anchor`, cũng nằm trong chuỗi): payload
    {"v": "nt2205-audit-anchor-v1", "spiffe_id", "boot_id", "seq": N, "hash": hex(h_N), "ts"}
JCS(payload) được ký bằng khóa Ed25519 KHÔNG xuất được của riêng service trong Vault Transit
(`audit-anchor-<service>`, policy chỉ cho đúng service đó ký) — mỗi 100 bản ghi hoặc 60 s nếu có bản ghi mới,
và khi tắt. Bộ kiểm (`verify_chain`) tính lại chuỗi: sửa/xóa/chèn/đổi thứ tự một bản ghi làm lệch hash từ
vị trí đó; cắt đuôi bị phát hiện ở điểm neo (bản ghi được neo không còn) hoặc báo là "đuôi chưa neo".

Giới hạn (ghi trong báo cáo): service bị chiếm có thể ghi sai ngay từ đầu; chuỗi chỉ chống sửa SAU khi ghi.
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import secrets
from dataclasses import dataclass, field

GENESIS_LABEL = b"nt2205-audit-v1"
ANCHOR_V = "nt2205-audit-anchor-v1"
CHAIN_FIELDS = ("boot_id", "seq", "prev_hash")


# ---------------------------------------------------------------- JCS (RFC 8785)
def _num(x) -> str:
    if isinstance(x, bool):
        return "true" if x else "false"
    if isinstance(x, int):
        return str(x)
    if not math.isfinite(x):
        raise ValueError("JCS: NaN/Infinity không biểu diễn được")
    if x == 0:
        return "0"
    sign = "-" if x < 0 else ""
    r = repr(abs(x))                          # chữ số ngắn nhất round-trip (giống ECMAScript)
    mant, _, exp = r.partition("e")
    ip, _, fp = mant.partition(".")
    full = (ip + fp).lstrip("0")
    stripped = full.rstrip("0")
    e10 = (int(exp) if exp else 0) - len(fp) + (len(full) - len(stripped))
    s, k = stripped, len(stripped)
    n = k + e10                               # giá trị = 0.s × 10^n
    if k <= n <= 21:
        out = s + "0" * (n - k)
    elif 0 < n <= 21:
        out = s[:n] + "." + s[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + s
    else:
        e = n - 1
        out = (s if k == 1 else s[0] + "." + s[1:]) + "e" + ("+" if e > 0 else "-") + str(abs(e))
    return sign + out


def _enc(v, out: list) -> None:
    if v is None:
        out.append("null")
    elif isinstance(v, (bool, int, float)):
        out.append(_num(v))
    elif isinstance(v, str):
        out.append(json.dumps(v, ensure_ascii=False))
    elif isinstance(v, (list, tuple)):
        out.append("[")
        for i, x in enumerate(v):
            if i:
                out.append(",")
            _enc(x, out)
        out.append("]")
    elif isinstance(v, dict):
        out.append("{")
        for i, k in enumerate(sorted(v, key=lambda s: str(s).encode("utf-16-be"))):
            if not isinstance(k, str):
                raise TypeError("JCS: khóa phải là chuỗi")
            if i:
                out.append(",")
            out.append(json.dumps(k, ensure_ascii=False))
            out.append(":")
            _enc(v[k], out)
        out.append("}")
    else:
        raise TypeError(f"JCS: kiểu không hỗ trợ {type(v).__name__}")


def jcs(v) -> bytes:
    """Chuẩn hóa JSON theo RFC 8785 (I-JSON: chuỗi UTF-8, khóa sắp theo đơn vị UTF-16, số kiểu ECMAScript)."""
    out: list[str] = []
    _enc(v, out)
    return "".join(out).encode("utf-8")


def plain(v):
    """Đưa giá trị Python về kiểu JSON thuần (như json.dumps(default=str)) để hash khớp với dòng log."""
    return json.loads(json.dumps(v, ensure_ascii=False, default=str))


# ---------------------------------------------------------------- chuỗi băm
def genesis(spiffe_id: str, boot_id: str) -> str:
    return hashlib.sha256(GENESIS_LABEL + b"\x00" + spiffe_id.encode() + b"\x00" + boot_id.encode()).hexdigest()


def link(prev_hash: str, rec_without_hash: dict) -> str:
    return hashlib.sha256(bytes.fromhex(prev_hash) + jcs(rec_without_hash)).hexdigest()


class Chain:
    """Không thread-safe tự thân: events.emit gọi seal() dưới khóa của nó."""

    def __init__(self, spiffe_id: str, boot_id: str | None = None):
        self.spiffe_id = spiffe_id
        self.boot_id = boot_id or secrets.token_hex(16)
        self.seq = 0
        self.head = genesis(spiffe_id, self.boot_id)

    def seal(self, rec: dict) -> dict:
        rec = plain(rec)
        rec.pop("hash", None)
        self.seq += 1
        rec.update(boot_id=self.boot_id, seq=self.seq, prev_hash=self.head)
        h = link(self.head, rec)
        rec["hash"] = h
        self.head = h
        return rec

    def snapshot(self) -> tuple[int, str]:
        return self.seq, self.head


def anchor_payload(spiffe_id: str, boot_id: str, seq: int, h: str, ts: str) -> bytes:
    return jcs({"v": ANCHOR_V, "spiffe_id": spiffe_id, "boot_id": boot_id, "seq": seq, "hash": h, "ts": ts})


# ---------------------------------------------------------------- bộ kiểm
@dataclass
class ChainReport:
    spiffe_id: str
    boot_id: str
    service: str | None = None
    pod: str | None = None
    records: int = 0
    first_seq: int | None = None
    last_seq: int | None = None
    anchors: int = 0
    anchors_valid: int = 0
    last_anchored_seq: int = 0
    errors: list = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors

    @property
    def unanchored_tail(self) -> int:
        return (self.last_seq or 0) - self.last_anchored_seq

    def as_dict(self) -> dict:
        return {"spiffe_id": self.spiffe_id, "service": self.service, "pod": self.pod, "boot_id": self.boot_id,
                "records": self.records, "first_seq": self.first_seq, "last_seq": self.last_seq,
                "anchors": self.anchors, "anchors_valid": self.anchors_valid,
                "last_anchored_seq": self.last_anchored_seq, "unanchored_tail": self.unanchored_tail,
                "ok": self.ok, "errors": self.errors[:20]}


def _verify_sig(pubkeys: dict, key_name: str | None, version, payload: bytes, sig: str | None) -> str | None:
    """None nếu chữ ký hợp lệ, ngược lại mã lỗi. pubkeys: {key_name: {version(str): base64 raw Ed25519}}."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if not sig or not key_name:
        return "anchor_unsigned"
    raw = (pubkeys.get(key_name) or {}).get(str(version))
    if raw is None:
        return "anchor_key_unknown"
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(raw)).verify(base64.b64decode(sig), payload)
    except (InvalidSignature, ValueError):
        return "anchor_signature_invalid"
    return None


def verify_chain(lines: list[dict], pubkeys: dict | None = None, *, require_genesis: bool = True) -> list[ChainReport]:
    """lines: các dòng JSON đã parse (một hay nhiều service/pod). Nhóm theo (spiffe_id, boot_id), sắp theo seq.

    Lỗi (mã ổn định): genesis_mismatch, seq_gap, seq_duplicate, prev_hash_mismatch, hash_mismatch,
    anchor_target_missing, anchor_hash_mismatch, anchor_* (chữ ký), missing_chain_fields."""
    groups: dict[tuple, list[dict]] = {}
    for r in lines:
        if not all(k in r for k in (*CHAIN_FIELDS, "hash", "spiffe_id")):
            continue
        groups.setdefault((r["spiffe_id"], r["boot_id"]), []).append(r)
    reports = []
    for (sid, boot), recs in groups.items():
        recs.sort(key=lambda r: r["seq"])
        rep = ChainReport(sid, boot, service=recs[0].get("service"), pod=recs[0].get("pod"))
        rep.records, rep.first_seq, rep.last_seq = len(recs), recs[0]["seq"], recs[-1]["seq"]
        by_seq: dict[int, dict] = {}
        prev = genesis(sid, boot) if (require_genesis and recs[0]["seq"] == 1) else recs[0]["prev_hash"]
        expect_seq = recs[0]["seq"]
        if require_genesis and recs[0]["seq"] != 1:
            rep.errors.append({"code": "seq_gap", "seq": 1, "detail": f"chuỗi bắt đầu ở seq {recs[0]['seq']}"})
        for r in recs:
            s = r["seq"]
            if s in by_seq:
                rep.errors.append({"code": "seq_duplicate", "seq": s})
                continue
            if s != expect_seq:
                rep.errors.append({"code": "seq_gap", "seq": expect_seq, "detail": f"thiếu {expect_seq}…{s - 1}"})
            if r["prev_hash"] != prev:
                rep.errors.append({"code": "genesis_mismatch" if s == 1 else "prev_hash_mismatch", "seq": s})
            body = {k: v for k, v in r.items() if k != "hash"}
            h = link(r["prev_hash"], body)
            if h != r["hash"]:
                rep.errors.append({"code": "hash_mismatch", "seq": s, "event": r.get("event")})
            by_seq[s] = r
            prev, expect_seq = r["hash"], s + 1
        for r in recs:
            if r.get("event") != "audit_anchor" or r.get("anchor_seq") is None:
                continue
            rep.anchors += 1
            n, h = r["anchor_seq"], r.get("anchor_hash")
            target = by_seq.get(n)
            if target is None:
                rep.errors.append({"code": "anchor_target_missing", "seq": r["seq"], "anchor_seq": n})
                continue
            if target["hash"] != h:
                rep.errors.append({"code": "anchor_hash_mismatch", "seq": r["seq"], "anchor_seq": n})
                continue
            if pubkeys is not None:
                payload = anchor_payload(sid, boot, n, h, r.get("anchor_ts", ""))
                err = _verify_sig(pubkeys, r.get("key_name"), r.get("key_version"), payload, r.get("signature"))
                if err:
                    rep.errors.append({"code": err, "seq": r["seq"], "anchor_seq": n})
                    continue
            rep.anchors_valid += 1
            rep.last_anchored_seq = max(rep.last_anchored_seq, n)
        reports.append(rep)
    return reports
