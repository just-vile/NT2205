"""Ghim digest image vào manifest + selector SPIRE + registry, từ services/images.lock.

images.lock: mỗi dòng `<service> <repo>@sha256:<digest>   # nguồn`. Sửa tại chỗ:
  services/k8s/gd3.yaml, services/k8s/gd4.yaml  dòng `image: <repo>@sha256:...` (mỗi service đúng 1 dòng)
  platform/identities/cluster-spiffe-ids.yaml    selector k8s:container-image của payment-svc
  platform/identities/registry.yaml              selectors của payment-svc
"""
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
lock = {}
for line in (root / "services/images.lock").read_text(encoding="utf-8").splitlines():
    line = line.split("#", 1)[0].strip()
    if line:
        svc, ref = line.split()
        lock[svc] = ref

manifests = [root / "services/k8s/gd3.yaml", root / "services/k8s/gd4.yaml"]
texts = {m: m.read_text(encoding="utf-8") for m in manifests if m.exists()}
for svc, ref in lock.items():
    repo = ref.split("@")[0]
    total = 0
    for m in texts:
        texts[m], n = re.subn(rf"(image: ){re.escape(repo)}@sha256:[0-9a-f]{{64}}", rf"\g<1>{ref}", texts[m])
        total += n
    if total != 1:
        sys.exit(f"{svc}: expected 1 image line across {[m.name for m in texts]}, found {total}")
for m, text in texts.items():
    m.write_text(text, encoding="utf-8", newline="\n")

pay = lock["payment-svc"]
for f in ("platform/identities/cluster-spiffe-ids.yaml", "platform/identities/registry.yaml"):
    p = root / f
    t = p.read_text(encoding="utf-8")
    t2, n = re.subn(r"k8s:container-image:[^\"\s]+", f"k8s:container-image:{pay}", t)
    if n != 1:
        sys.exit(f"{p}: expected 1 container-image selector, found {n}")
    p.write_text(t2, encoding="utf-8", newline="\n")
print("pinned:", ", ".join(f"{k}={v.split('@')[1][:19]}…" for k, v in lock.items()))
