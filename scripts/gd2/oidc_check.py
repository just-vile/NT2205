"""Chạy TRONG pod probe (có spiffe, pyjwt): lấy JWT-SVID qua Workload API rồi xác minh nó như một bên ngoài
(Vault JWT auth ở GĐ5) sẽ làm — chỉ dùng OIDC Discovery Provider qua HTTPS:
  1. Tin Root CA offline (bundle X.509 của nt2205.lab) để kiểm chứng chỉ TLS của OIDC provider (DNS SAN).
  2. GET /.well-known/openid-configuration → issuer, jwks_uri.  3. GET /keys → JWKS.
  4. Xác minh chữ ký ES256 + aud + exp + iss bằng khóa đúng kid; thử thêm aud sai và token bị sửa (phải hỏng).
In một JSON kết quả trên stdout.
"""
import json, ssl, sys, time, urllib.request
import jwt
from spiffe import WorkloadApiClient

OIDC = "spire-spiffe-oidc-discovery-provider.spire-server.svc"
AUD = sys.argv[1] if len(sys.argv) > 1 else "spiffe://nt2205.lab/ns/shop/sa/payment-svc"
out = {"oidc_host": OIDC, "audience": AUD}
c = WorkloadApiClient(default_timeout=10)
bundle = c.fetch_x509_bundles().get_bundle_for_trust_domain(c.fetch_x509_svid().spiffe_id.trust_domain)
from cryptography.hazmat.primitives import serialization, hashes
cafile = "/tmp/nt2205-bundle.pem"
with open(cafile, "w") as f:
    for a in bundle.x509_authorities:
        f.write(a.public_bytes(serialization.Encoding.PEM).decode())
out["bundle_authorities"] = sorted(a.subject.rfc4514_string() for a in bundle.x509_authorities)
ctx = ssl.create_default_context(cafile=cafile)
ctx.minimum_version = ssl.TLSVersion.TLSv1_2

def get(path):
    with urllib.request.urlopen(f"https://{OIDC}{path}", context=ctx, timeout=10) as r:
        return json.loads(r.read()), r
disc, r = get("/.well-known/openid-configuration")
out["discovery"] = disc
sock = r.fp.raw._sock if hasattr(r.fp, "raw") else None
jwks, _ = get("/keys")
out["jwks_kids"] = [k.get("kid") for k in jwks["keys"]]
out["jwks_kty"] = sorted({f'{k.get("kty")}/{k.get("crv")}' for k in jwks["keys"]})

lat = []
for _ in range(5):
    t = time.perf_counter(); tok = c.fetch_jwt_svid(audience={AUD}).token; lat.append((time.perf_counter() - t) * 1000)
out["jwt_fetch_ms"] = [round(x, 1) for x in lat]
hdr = jwt.get_unverified_header(tok)
out["jwt_header"] = hdr
key = next(jwt.PyJWK(k) for k in jwks["keys"] if k.get("kid") == hdr["kid"])
claims = jwt.decode(tok, key.key, algorithms=["ES256"], audience=AUD, issuer=disc["issuer"],
                    options={"require": ["exp", "iat", "sub", "aud"]})
out["jwt_claims"] = claims
out["jwt_ttl_s"] = claims["exp"] - claims["iat"]
out["verify_ok"] = True
def must_fail(name, fn):
    try:
        fn(); out[name] = "ACCEPTED (lỗi!)"
    except Exception as e:
        out[name] = f"rejected: {type(e).__name__}"
must_fail("wrong_aud", lambda: jwt.decode(tok, key.key, algorithms=["ES256"], audience="spiffe://nt2205.lab/ns/shop/sa/report-svc"))
h, p, s = tok.split(".")
import base64
pl = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
pl["sub"] = "spiffe://nt2205.lab/ns/shop/sa/payment-svc"
forged = h + "." + base64.urlsafe_b64encode(json.dumps(pl).encode()).rstrip(b"=").decode() + "." + s
must_fail("tampered_sub", lambda: jwt.decode(forged, key.key, algorithms=["ES256"], audience=AUD))
must_fail("alg_none", lambda: jwt.decode(jwt.encode(claims, None, algorithm="none"), key.key, algorithms=["ES256"], audience=AUD))
print(json.dumps(out, indent=1, ensure_ascii=False))
