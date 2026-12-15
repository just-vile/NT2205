"""GĐ7 — Track J (rút gọn): đo trao đổi khóa TLS 1.3 của trustkit theo nhóm (D9).

Chạy BÊN TRONG image service (cùng Python 3.12 + OpenSSL 3.5.9 + trustkit như trong cụm):

    python /gd7/pqc.py run /out/pqc-<TS>.jsonl [N]

- Dựng chain giống SVID thật (Root P-384 → Intermediate P-256 pathlen:1 → CA "SPIRE" P-256 pathlen:0 →
  leaf P-256 có đúng 1 URI SAN spiffe://nt2205.lab/...). Khóa chỉ để đo, sinh mới mỗi lần, nằm trong thư mục
  tạm của container và bị xóa khi container kết thúc. Không dùng khóa nào của lab.
- Mỗi biến thể chạy trong một tiến trình con với OPENSSL_CONF riêng (Python 3.12 không có API đặt nhóm
  TLS 1.3; cấu hình `Groups` trong system_default là cách duy nhất). Biến thể `default` dùng cấu hình mặc
  định của image, tức đúng như service trong cụm.
- Bắt tay = trustkit.tls.make_context (TLS 1.3 only, CERT_REQUIRED hai phía, kiểm exact SPIFFE ID) qua cặp
  MemoryBIO trong cùng tiến trình: đếm chính xác số byte mỗi chiều, thời gian là tổng CPU của cả hai phía.
- Nhóm thật sự được chọn: Python 3.12 không báo, nên lấy từ `openssl s_client -brief` (cùng libssl, cùng
  cấu hình), và đối chiếu bằng kích thước ServerHello.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import ssl
import statistics
import subprocess
import sys
import tempfile
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

TD = "nt2205.lab"
CLIENT_ID = f"spiffe://{TD}/ns/shop/sa/order-svc"
SERVER_ID = f"spiffe://{TD}/ns/shop/sa/payment-svc"
VARIANTS = {            # tên → chuỗi Groups (None = cấu hình mặc định của image)
    "default": None,
    "X25519": "X25519",
    "secp256r1": "secp256r1",
    "X25519MLKEM768": "X25519MLKEM768",
    "SecP256r1MLKEM768": "SecP256r1MLKEM768",
}


# ---------------------------------------------------------------- PKI đo (khóa dùng một lần)
def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "nt2205-gd7-bench"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(subject, pub, issuer, ikey, *, ca: bool, pathlen=None, uri=None, days=1):
    now = dt.datetime.now(dt.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(pub)
         .serial_number(x509.random_serial_number())
         .not_valid_before(now - dt.timedelta(minutes=1)).not_valid_after(now + dt.timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=pathlen), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False))
    if ca:
        b = b.add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
    else:
        b = (b.add_extension(x509.KeyUsage(True, False, True, False, False, False, False, False, False), critical=True)
             .add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH,
                                                   x509.ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
             .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(uri)]), critical=True))
    if ikey is not None:
        b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ikey.public_key()), critical=False)
    alg = hashes.SHA384() if isinstance(ikey.curve, ec.SECP384R1) else hashes.SHA256()
    return b.sign(ikey, alg)


def make_pki(d: str) -> None:
    root_k = ec.generate_private_key(ec.SECP384R1())
    root = _cert(_name("bench root"), root_k.public_key(), _name("bench root"), root_k, ca=True, days=2)
    int_k = ec.generate_private_key(ec.SECP256R1())
    inter = _cert(_name("bench intermediate"), int_k.public_key(), root.subject, root_k, ca=True, pathlen=1)
    spire_k = ec.generate_private_key(ec.SECP256R1())
    spire = _cert(x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
                             x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SPIFFE")]),
                  spire_k.public_key(), inter.subject, int_k, ca=True, pathlen=0)
    pem = lambda c: c.public_bytes(serialization.Encoding.PEM)  # noqa: E731
    with open(os.path.join(d, "root.pem"), "wb") as f:
        f.write(pem(root))
    for role, sid in (("client", CLIENT_ID), ("server", SERVER_ID)):
        k = ec.generate_private_key(ec.SECP256R1())
        leaf = _cert(x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
                                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SPIRE")]),
                     k.public_key(), spire.subject, spire_k, ca=False, uri=sid)
        with open(os.path.join(d, f"{role}.chain.pem"), "wb") as f:
            f.write(pem(leaf) + pem(spire) + pem(inter))
        with open(os.path.join(d, f"{role}.key.pem"), "wb") as f:
            f.write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))


def _svid(d: str, role: str, sid: str):
    from trustkit.spiffeid import parse
    from trustkit.svid import Svid
    with open(os.path.join(d, f"{role}.chain.pem"), "rb") as f:
        chain = tuple(x509.load_pem_x509_certificates(f.read()))
    with open(os.path.join(d, f"{role}.key.pem"), "rb") as f:
        key = serialization.load_pem_private_key(f.read(), None)
    with open(os.path.join(d, "root.pem"), "rb") as f:
        bundle = tuple(x509.load_pem_x509_certificates(f.read()))
    return Svid(parse(sid), chain, key, bundle)


# ---------------------------------------------------------------- đo trong tiến trình con
def _pump(src: ssl.MemoryBIO, dst: ssl.MemoryBIO) -> int:
    data = src.read()
    if data:
        dst.write(data)
    return len(data)


def _handshake(cctx, sctx) -> tuple[int, int, list[int], list[int]]:
    cin, cout, sin, sout = ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO()
    c = cctx.wrap_bio(cin, cout, server_side=False)
    s = sctx.wrap_bio(sin, sout, server_side=True)
    c2s = s2c = 0
    flights_c2s: list[int] = []
    flights_s2c: list[int] = []
    cdone = sdone = False
    for _ in range(20):
        if not cdone:
            try:
                c.do_handshake()
                cdone = True
            except ssl.SSLWantReadError:
                pass
        n = _pump(cout, sin)
        if n:
            c2s += n
            flights_c2s.append(n)
        if not sdone:
            try:
                s.do_handshake()
                sdone = True
            except ssl.SSLWantReadError:
                pass
        n = _pump(sout, cin)
        if n:
            s2c += n
            flights_s2c.append(n)
        if cdone and sdone and not cout.pending and not sout.pending:
            break
    if not (cdone and sdone):
        raise RuntimeError("handshake did not complete")
    if c.spiffe_peer is None or s.spiffe_peer is None:
        raise RuntimeError("trustkit peer check missing")
    if c.spiffe_peer.spiffe_id != SERVER_ID or s.spiffe_peer.spiffe_id != CLIENT_ID:
        raise RuntimeError("wrong peer identity")
    return c2s, s2c, flights_c2s, flights_s2c


def measure(variant: str, d: str, n: int) -> dict:
    from trustkit.spiffeid import PeerPolicy
    from trustkit.tls import make_context
    quiet = lambda rec: None  # noqa: E731  (không in sự kiện authn cho mỗi lần bắt tay)
    cctx = make_context(_svid(d, "client", CLIENT_ID), PeerPolicy(TD, [SERVER_ID]), server=False, on_event=quiet)
    sctx = make_context(_svid(d, "server", SERVER_ID), PeerPolicy(TD, [CLIENT_ID]), server=True, on_event=quiet)
    for _ in range(20):                       # khởi động
        _handshake(cctx, sctx)
    times, sizes = [], set()
    flights = None
    for _ in range(n):
        t0 = time.perf_counter_ns()
        c2s, s2c, fc, fs = _handshake(cctx, sctx)
        times.append((time.perf_counter_ns() - t0) / 1e6)
        sizes.add((c2s, s2c))
        flights = (fc, fs)
    c2s, s2c = sorted(sizes)[len(sizes) // 2]
    times.sort()
    q = lambda p: times[min(len(times) - 1, int(round(p * (len(times) - 1))))]  # noqa: E731
    return {
        "variant": variant, "groups_conf": VARIANTS[variant] or "(mặc định image)", "n": n,
        "client_to_server_bytes": c2s, "server_to_client_bytes": s2c, "total_bytes": c2s + s2c,
        "client_hello_bytes": flights[0][0], "server_first_flight_bytes": flights[1][0],
        "client_flights": flights[0], "server_flights": flights[1], "size_variants": len(sizes),
        "handshake_ms_p50": round(statistics.median(times), 3), "handshake_ms_p95": round(q(0.95), 3),
        "handshake_ms_p99": round(q(0.99), 3), "handshake_ms_min": round(times[0], 3),
        "tls_version": "TLSv1.3", "openssl": ssl.OPENSSL_VERSION, "python": sys.version.split()[0],
    }


# ---------------------------------------------------------------- tên nhóm từ openssl s_client
def negotiated_group(d: str, env: dict) -> str:
    port = "44330"
    srv = subprocess.Popen(
        ["openssl", "s_server", "-quiet", "-accept", port, "-tls1_3", "-cert", f"{d}/server.chain.pem",
         "-key", f"{d}/server.key.pem", "-cert_chain", f"{d}/server.chain.pem", "-CAfile", f"{d}/root.pem",
         "-Verify", "3", "-naccept", "1"],
        env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.6)
        out = subprocess.run(
            ["openssl", "s_client", "-connect", f"127.0.0.1:{port}", "-tls1_3", "-brief",
             "-cert", f"{d}/client.chain.pem", "-key", f"{d}/client.key.pem", "-cert_chain", f"{d}/client.chain.pem",
             "-CAfile", f"{d}/root.pem", "-verify_return_error"],
            env=env, input=b"", capture_output=True, timeout=20)
        txt = (out.stdout + out.stderr).decode(errors="replace")
        # OpenSSL 3.5 -brief: nhóm lai/PQ → "Negotiated TLS1.3 group: X"; nhóm cổ điển → "Peer Temp Key: X, N bits"
        for prefix in ("Negotiated TLS1.3 group:", "Peer Temp Key:", "Server Temp Key:"):
            for line in txt.splitlines():
                if line.strip().startswith(prefix):
                    parts = [p.strip() for p in line.split(":", 1)[1].split(",")]
                    return parts[1] if parts[0] == "ECDH" and len(parts) > 1 else parts[0]  # "ECDH, prime256v1, 256 bits"
        return "unknown"
    finally:
        srv.kill()
        srv.wait()


def conf_for(d: str, groups: str | None) -> dict:
    env = dict(os.environ)
    if groups:
        p = os.path.join(d, f"openssl-{groups}.cnf")
        with open(p, "w") as f:
            f.write("openssl_conf = openssl_init\n[openssl_init]\nssl_conf = ssl_sect\n"
                    "[ssl_sect]\nsystem_default = sd\n[sd]\nGroups = " + groups + "\n")
        env["OPENSSL_CONF"] = p
    return env


def main() -> None:
    if sys.argv[1] == "measure":
        print(json.dumps(measure(sys.argv[2], sys.argv[3], int(sys.argv[4]))))
        return
    out, n = sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 300
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with tempfile.TemporaryDirectory() as d:
        make_pki(d)
        rows = []
        for v, g in VARIANTS.items():
            env = conf_for(d, g)
            r = subprocess.run([sys.executable, __file__, "measure", v, d, str(n)], env=env,
                               capture_output=True, text=True, timeout=600)
            if r.returncode != 0:
                rows.append({"variant": v, "error": (r.stderr or r.stdout)[-400:]})
                continue
            rec = json.loads(r.stdout.strip().splitlines()[-1])
            rec["negotiated_group"] = negotiated_group(d, env)
            rec["ts"] = ts
            rec["image"] = os.environ.get("NT2205_IMAGE", "")
            rows.append(rec)
            print(f"{v:18} group={rec['negotiated_group']:18} c→s={rec['client_to_server_bytes']:5} "
                  f"s→c={rec['server_to_client_bytes']:5} p50={rec['handshake_ms_p50']:.3f} ms "
                  f"p95={rec['handshake_ms_p95']:.3f} ms", file=sys.stderr)
    with open(out, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    if any("error" in r for r in rows):
        sys.exit(1)


if __name__ == "__main__":
    main()
