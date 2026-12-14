"""policy_version có ràng buộc với nội dung policy (Track E).

  python scripts/gd4/policy_manifest.py check    # make test: lỗi nếu policy đổi mà chưa tăng version
  python scripts/gd4/policy_manifest.py bump X.Y.Z "mô tả thay đổi"

policies/manifest.json = {policy_version, sha256, files, history[]}. sha256 tính trên các file Rego KHÔNG
phải test (tên + nội dung, LF), cùng tập file mà deploy.sh nạp vào OPA. `check` đòi:
  * sha256 hiện tại = manifest.sha256 (đổi policy mà quên bump → lỗi);
  * policy_version trong authz.rego = manifest.policy_version;
  * version mới chưa từng dùng cho một sha256 khác (history).
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
POL = ROOT / "policies" / "nt2205"
MANIFEST = ROOT / "policies" / "manifest.json"


def files() -> list[pathlib.Path]:
    return sorted(p for p in POL.glob("*.rego") if not p.name.endswith("_test.rego"))


def digest() -> str:
    h = hashlib.sha256()
    for p in files():
        h.update(p.name.encode() + b"\0" + p.read_bytes().replace(b"\r\n", b"\n") + b"\0")
    return h.hexdigest()


def rego_version() -> str:
    m = re.search(r'^policy_version := "([^"]+)"', (POL / "authz.rego").read_text(encoding="utf-8"), re.M)
    if not m:
        sys.exit("authz.rego: không thấy policy_version")
    return m.group(1)


def check() -> int:
    m = json.loads(MANIFEST.read_text(encoding="utf-8"))
    cur, ver = digest(), rego_version()
    errs = []
    if cur != m["sha256"]:
        errs.append(f"policy đã đổi (sha256 {cur[:16]}… ≠ manifest {m['sha256'][:16]}…): tăng policy_version rồi "
                    f"chạy `python scripts/gd4/policy_manifest.py bump <version> <mô tả>`")
    if ver != m["policy_version"]:
        errs.append(f"authz.rego policy_version={ver} ≠ manifest {m['policy_version']}")
    for h in m.get("history", []):
        if h["policy_version"] == m["policy_version"] and h["sha256"] != m["sha256"]:
            errs.append(f"version {h['policy_version']} đã dùng cho nội dung khác ({h['sha256'][:16]}…)")
    for e in errs:
        print("LỖI:", e)
    if not errs:
        print(f"policy_version {ver} sha256 {cur} — khớp manifest ({len(files())} file: "
              f"{', '.join(p.name for p in files())})")
    return 1 if errs else 0


def bump(version: str, note: str) -> int:
    m = json.loads(MANIFEST.read_text(encoding="utf-8")) if MANIFEST.exists() else {"history": []}
    if any(h["policy_version"] == version for h in m.get("history", [])):
        sys.exit(f"version {version} đã có trong history")
    if rego_version() != version:
        sys.exit(f"sửa policy_version trong authz.rego thành {version} trước")
    d = digest()
    m.update(policy_version=version, sha256=d, files=[p.name for p in files()])
    m.setdefault("history", []).append({"policy_version": version, "sha256": d, "date": dt.date.today().isoformat(),
                                        "note": note})
    MANIFEST.write_text(json.dumps(m, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"manifest: {version} {d}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "check":
        sys.exit(check())
    if len(sys.argv) == 4 and sys.argv[1] == "bump":
        sys.exit(bump(sys.argv[2], sys.argv[3]))
    sys.exit(__doc__)
