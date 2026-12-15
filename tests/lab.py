"""GĐ6 — điều khiển lab từ laptop cho bộ pytest AT-01 … AT-15.

Mỗi "suite" là một kịch bản chạy TRÊN cp-01 (scripts/gdN/remote.sh, đẩy lên ~/gdN bằng tar qua SSH), in mỗi ca một
dòng JSON. Suite chạy một lần trong một phiên pytest (cache), nhiều test dùng chung. Kết quả thô (đã chặn token)
ghi vào docs/GD6/evidence/raw/<suite>-<TS>.jsonl, stderr vào .log.

Chuẩn hóa: mọi ca (GĐ3 CSV, GĐ4/GĐ5 expected_status, GĐ6 expected_decision) → dict D7 (xem D7_FIELDS).
"""
from __future__ import annotations

import csv
import io
import json
import os
import re
import shlex
import subprocess
import sys
import tarfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SSH_CFG = ROOT / "infra" / "ssh_config"
# Windows: "bash" trên PATH của tiến trình con có thể là WSL (System32\bash.exe) → dùng Git Bash nếu có
_GIT_BASH = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Git" / "bin" / "bash.exe"
BASH = str(_GIT_BASH) if os.name == "nt" and _GIT_BASH.exists() else "bash"


def posix(p: Path) -> str:
    return str(p).replace("\\", "/")


EVID = ROOT / "docs" / "GD6" / "evidence"
RAW = EVID / "raw"
TS = os.environ.get("GD6_TS") or datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
TOKEN_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.|hvs\.[A-Za-z0-9_-]{20,}")

# file đẩy lên cp-01 cho từng thư mục remote
PUSH = {
    "gd3": [("scripts/gd3", ["attack.py", "remote.sh"]), ("services", ["images.lock"])],
    "gd4": [("scripts/gd4", ["probe.py", "remote.sh"]), ("services", ["images.lock"]), ("pki/certs", ["root-ca.crt"])],
    "gd5": [("scripts/gd5", ["probe5.py", "remote.sh", "lib.py", "loki_dump.py", "dash_check.py"]),
            ("scripts/gd4", ["probe.py"]), ("services", ["images.lock"]), ("pki/certs", ["root-ca.crt"])],
    "gd6": [("scripts/gd6", ["remote.sh", "mon.py"]), ("services", ["images.lock"]),
            ("platform/identities", ["cluster-spiffe-ids.yaml"])],
}

# AT → invariant + track (kế hoạch, mục "Kịch bản demo và đánh giá bảo mật")
CATALOG = {
    "AT-01": ("I1", "A", "Pod lạ trong namespace rogue, cùng subnet, gọi thẳng payment-svc"),
    "AT-02": ("I2", "B", "Pod dùng service account của service khác / image khác"),
    "AT-03": ("I9", "C", "Chứng chỉ do CA tự dựng ký, đúng định dạng SPIFFE ID"),
    "AT-04": ("I2, I6", "C", "report-svc dùng SVID hợp lệ của chính nó, giả làm order-svc"),
    "AT-05": ("I3", "B, C", "Dùng lại X.509-SVID đã hết hạn; Agent ngừng"),
    "AT-06": ("I4", "D", "Đánh cắp JWT-SVID / request đã ký rồi phát lại từ pod khác"),
    "AT-07": ("I4, I10", "D", "Gateway bị chiếm sửa body và header X-User"),
    "AT-08": ("I5", "E", "report-svc gọi POST /payments với SVID hợp lệ"),
    "AT-09": ("I5", "E", "OPA ngừng hoạt động"),
    "AT-10": ("I7", "F", "Forward nguyên token Keycloak của người dùng tới payment-svc"),
    "AT-11": ("I7", "F", "Xin token exchange với scope rộng hơn / aud sai; dùng sai token ủy quyền"),
    "AT-12": ("I6", "H", "report-svc gọi Vault Transit unwrap DEK của payments"),
    "AT-13": ("I8", "B, H", "Thu hồi danh tính payment-svc trong SPIRE"),
    "AT-14": ("I3", "G/H", "Quét secret tĩnh trong repo, image và biến môi trường"),
    "AT-15": ("I1, I3", "A", "Pod gọi 169.254.169.254 lấy credential / instance identity document"),
}

D7_FIELDS = ["at", "case_id", "kind", "system", "track", "invariant", "scenario", "attacker", "target",
             "expected_decision", "expected_reason", "actual_decision", "actual_reason", "http_status", "result",
             "attack_blocked", "metric", "suite", "run_ts"]


def log(msg: str) -> None:
    print(f"[gd6 {datetime.now(timezone.utc):%H:%M:%S}] {msg}", file=sys.stderr, flush=True)


def ssh(host: str, command: str, *, input: bytes | None = None, timeout: float = 3600) -> subprocess.CompletedProcess:
    args = ["ssh", "-F", str(SSH_CFG), "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "ConnectionAttempts=3",
            "-o", "ServerAliveInterval=20", "-o", "ServerAliveCountMax=6", host, command]
    return subprocess.run(args, input=input, capture_output=True, timeout=timeout)


def push(name: str) -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for d, files in PUSH[name]:
            for f in files:
                data = (ROOT / d / f).read_bytes().replace(b"\r\n", b"\n")
                ti = tarfile.TarInfo(f)
                ti.size, ti.mode, ti.mtime = len(data), 0o755 if f.endswith(".sh") else 0o644, int(time.time())
                t.addfile(ti, io.BytesIO(data))
    p = ssh("cp-01", f"rm -rf ~/{name} && mkdir -p ~/{name} && tar -xzf - -C ~/{name}", input=buf.getvalue(), timeout=120)
    if p.returncode != 0:
        raise RuntimeError(f"push {name}: {p.stderr.decode(errors='replace')[:400]}")


def guard(text: str, where: str) -> None:
    if TOKEN_RE.search(text):
        raise RuntimeError(f"phát hiện token trong đầu ra {where} — không ghi bằng chứng")


def save(name: str, text: str, ext: str = "jsonl") -> Path:
    RAW.mkdir(parents=True, exist_ok=True)
    p = RAW / f"{name}-{TS}.{ext}"
    p.write_text(text, encoding="utf-8")
    return p


def rows_of(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        if line.startswith("{"):
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    return out


def remote(name: str, *args: str, tag: str | None = None, timeout: float = 3600) -> list[dict]:
    """Chạy ~/<name>/remote.sh ARGS trên cp-01, lưu thô, trả các dòng JSON."""
    push(name)
    tag = tag or f"{name}-{'-'.join(args)}"
    log(f"remote {name} {' '.join(args)} …")
    t0 = time.time()
    p = ssh("cp-01", f"bash ~/{name}/remote.sh " + " ".join(shlex.quote(a) for a in args), timeout=timeout)
    out, err = p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")
    guard(out + err, tag)
    save(tag, out)
    if err.strip():
        save(tag, err, "log")
    rows = rows_of(out)
    log(f"remote {name} {' '.join(args)}: {len(rows)} dòng, rc={p.returncode}, {time.time() - t0:.0f} s")
    return rows


def since_now() -> str:
    return (datetime.now(timezone.utc) - timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------------------------------------ chuẩn hóa D7
def _status_decision(s) -> str:
    return "allow" if str(s or "").startswith("2") else "deny"


def normalize(r: dict, suite: str, system: str | None = None) -> dict:
    """Một ca bất kỳ → dòng D7. result = PASS khi thực tế khớp mong đợi (quyết định + lý do)."""
    at = (r.get("at") or r.get("attack") or "").strip()
    if "expected_status" in r:  # GĐ4 / GĐ5
        es = str(r.get("expected_status") or "")
        exp = "allow" if es.startswith("2") or es == "0" else "deny"
        act = "allow" if (str(r.get("actual_status")).startswith("2") or (es == "0" and r.get("actual_status") == 0)) else "deny"
        ok = bool(r.get("pass"))
        er, ar = r.get("expected_reason") or "", r.get("actual_reason") or ""
        status = r.get("actual_status")
        attacker = r.get("actor") or r.get("attacker") or ""
    else:  # GĐ3 (CSV sau report.py) / GĐ6
        exp, act = r.get("expected_decision") or "", r.get("actual_decision") or ""
        er, ar = r.get("expected_reason") or "", r.get("actual_reason") or ""
        p = r.get("pass")
        ok = (p is True) or (str(p).upper() in ("PASS", "TRUE"))
        status = r.get("http_status") or r.get("status") or ""
        attacker = r.get("attacker") or ""
    sysname = system or r.get("system") or "new"
    if at.startswith("AT-"):
        kind = "control" if (exp == "allow" and sysname == "new") else "attack"
    elif "đối chứng" in at or at == "":
        kind = "control" if exp == "allow" or at.startswith("đối chứng") else "attack"
    else:
        kind = "drill"
    inv, track, _ = CATALOG.get(at[:5], ("", r.get("track") or "", ""))
    metric = {k: r[k] for k in ("revocation_to_deny_s", "restore_to_ok_s", "apply_s", "rotation_frac_ttl",
                                "entry_removed_s", "outage_s", "vault_login_gap_s", "key_age_days", "findings") if r.get(k) not in (None, "")}
    return {
        "at": at, "case_id": r.get("id") or r.get("case_id") or "", "kind": kind, "system": sysname,
        "track": r.get("track") or track, "invariant": inv,
        "scenario": (r.get("desc") or r.get("scenario") or "")[:300], "attacker": attacker,
        "target": r.get("target") or "", "expected_decision": exp, "expected_reason": er,
        "actual_decision": act, "actual_reason": str(ar)[:160],
        "http_status": "" if status is None else status, "result": "PASS" if ok else "FAIL",
        "attack_blocked": ("yes" if act == "deny" else "no") if kind == "attack" else "",
        "metric": json.dumps(metric, ensure_ascii=False) if metric else "", "suite": suite, "run_ts": TS,
    }


def gd3_rows(cases: Path, logs: Path, at02: Path) -> list[dict]:
    """Ghép ca GĐ3 với log server bằng chính scripts/gd3/report.py (cùng luật ĐẠT/TRƯỢT như GĐ3)."""
    out = RAW / f"gd3-d3-{TS}.csv"
    p = subprocess.run([sys.executable, "-X", "utf8", str(ROOT / "scripts/gd3/report.py"), str(cases), str(logs),
                        str(at02), str(out)], capture_output=True, text=True, encoding="utf-8")
    save("gd3-report", p.stdout + p.stderr, "txt")
    with open(out, encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


def raw_path(tag: str) -> Path:
    return RAW / f"{tag}-{TS}.jsonl"
