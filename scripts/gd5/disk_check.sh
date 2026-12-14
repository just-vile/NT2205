#!/usr/bin/env bash
# CHK-EBS (TR-20) — chạy trên MỘT node với sudo: `sudo bash -s NODE FP... < disk_check.sh`.
# Ai có snapshot EBS của node thấy gì? Tìm khóa riêng PEM trên đĩa (không theo tmpfs: volume Secret của pod, /run),
# so SHA-256(SPKI) với khóa của CA cần bảo vệ (FP = fingerprint khóa công khai Root offline, pki_int, CA SPIRE),
# tìm unseal key / root token / token Vault, và kiểm dữ liệu Vault + datastore SPIRE không có PEM/khóa ở dạng rõ.
# In MỘT dòng JSON, không in nội dung file (chỉ đường dẫn, kích thước, fingerprint).
set -uo pipefail
NODE=$1; shift
PROTECTED=("$@")
python3 - "$NODE" "${PROTECTED[@]}" <<'PY'
import hashlib, json, os, re, subprocess, sys
node, protected = sys.argv[1], set(sys.argv[2:])
ROOTS = ["/etc", "/root", "/home", "/opt", "/tmp", "/var/tmp", "/var/lib/nt2205", "/var/lib/rancher/k3s/server",
         "/var/lib/rancher/k3s/agent/etc", "/var/lib/rancher/k3s/agent/client-ca.crt", "/var/lib/rancher/k3s/storage",
         "/var/lib/kubelet"]
SKIP = ("/var/lib/rancher/k3s/agent/containerd",)      # lớp image (nội dung công khai từ registry)
PEM_KEY = re.compile(rb"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----")
VAULT_TOK = re.compile(rb"\bhvs\.[A-Za-z0-9_-]{20,}")
dev_root = {}

def files():
    for r in ROOTS:
        if not os.path.exists(r):
            continue
        rdev = os.stat(r).st_dev
        for d, dirs, fs in os.walk(r):
            if d.startswith(SKIP):
                dirs[:] = []
                continue
            # không đi qua điểm mount khác (tmpfs của volume Secret, overlay …) — snapshot EBS không chứa chúng
            dirs[:] = [x for x in dirs if os.lstat(os.path.join(d, x)).st_dev == rdev]
            for f in fs:
                p = os.path.join(d, f)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if os.path.isfile(p) and not os.path.islink(p) and st.st_dev == rdev and st.st_size < 64 * 1024 * 1024:
                    yield p, st.st_size

def spki_fp(pem: bytes):
    try:
        pub = subprocess.run(["openssl", "pkey", "-pubout", "-outform", "DER"], input=pem, capture_output=True, check=True).stdout
        return hashlib.sha256(pub).hexdigest()
    except subprocess.CalledProcessError:
        return None

keys, names, toks, vault_sealed, scanned = [], [], [], [], 0
for p, size in files():
    scanned += 1
    base = os.path.basename(p).lower()
    if re.search(r"unseal|root[-_]?token", base):
        # Vault (storage file, seal Shamir): keyring barrier được MÃ HÓA bằng khóa ghép từ các mảnh Shamir (mảnh
        # nằm ngoài cụm) — có mặt là bình thường, không phải unseal key dạng rõ. Ghi riêng.
        (vault_sealed if p.endswith("/core/hsm/_barrier-unseal-keys") else names).append(p)
    try:
        with open(p, "rb") as fh:
            data = fh.read()
    except OSError:
        continue
    if VAULT_TOK.search(data):
        toks.append(p)
    for m in PEM_KEY.finditer(data):
        end = data.find(b"-----END", m.end())
        end = data.find(b"-----", end + 8) + 5 if end > 0 else -1
        block = data[m.start():end] if end > 0 else b""
        fp = spki_fp(block) if block else None
        cls = ("k3s" if "/var/lib/rancher/k3s/" in p and "/storage/" not in p else
               "pv:" + p.split("/storage/")[1].split("/")[0].split("_", 1)[-1] if "/storage/" in p else
               "kubelet" if p.startswith("/var/lib/kubelet") else
               "spire-datastore" if p.startswith("/var/lib/nt2205") else "other")
        keys.append({"path": p, "class": cls, "spki_sha256": (fp or "?")[:16], "protected_ca": fp in protected})

def grep_dir(d, pat):
    n = 0
    for p, _ in ((os.path.join(a, f), 0) for a, _, fs in os.walk(d) for f in fs):
        try:
            with open(p, "rb") as fh:
                n += bool(re.search(pat, fh.read()))
        except OSError:
            pass
    return n

stor = "/var/lib/rancher/k3s/storage"
vault_dirs = [os.path.join(stor, x) for x in (os.listdir(stor) if os.path.isdir(stor) else []) if x.endswith("_security_data-vault-0")]
res = {"node": node, "files_scanned": scanned, "private_keys": keys,
       "private_keys_by_class": {c: sum(k["class"] == c for k in keys) for c in sorted({k["class"] for k in keys})},
       "protected_ca_keys_found": [k["path"] for k in keys if k["protected_ca"]],
       "unseal_or_root_token_files": names, "vault_barrier_keyring_encrypted": vault_sealed, "vault_token_files": toks,
       "vault_data_dirs": len(vault_dirs),
       "vault_data_files_with_pem": sum(grep_dir(d, rb"-----BEGIN") for d in vault_dirs),
       "spire_datastore_files_with_private_key": grep_dir("/var/lib/nt2205", PEM_KEY.pattern) if os.path.isdir("/var/lib/nt2205") else None,
       "k3s_secrets_encryption": os.path.exists("/var/lib/rancher/k3s/server/cred/encryption-config.json")}
print(json.dumps(res, ensure_ascii=False))
PY
