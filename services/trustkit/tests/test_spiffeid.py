import pytest
from pki import ORDER, PAYMENT

from trustkit.spiffeid import IdentityError, PeerPolicy, check_leaf_profile, from_certificate, parse


@pytest.mark.parametrize("v", [ORDER, "spiffe://nt2205.lab", "spiffe://a-b_c.d/x/y.z/_-"])
def test_parse_ok(v):
    assert str(parse(v)) == v


@pytest.mark.parametrize("v", [
    "", "http://nt2205.lab/x", "SPIFFE://nt2205.lab/x", "spiffe://NT2205.lab/x", "spiffe://nt2205.lab/",
    "spiffe://nt2205.lab//x", "spiffe://nt2205.lab/./x", "spiffe://nt2205.lab/x/..", "spiffe://nt2205.lab/x?y",
    "spiffe://nt2205.lab/x#y", "spiffe://user@nt2205.lab/x", "spiffe://nt2205.lab:443/x", "spiffe:///x",
    "spiffe://nt2205.lab/x y", "spiffe://nt2205.lab/" + "a" * 2100])
def test_parse_rejects(v):
    with pytest.raises(IdentityError):
        parse(v)


def test_policy_exact_match_only():
    p = PeerPolicy("nt2205.lab", [ORDER])
    p.check(parse(ORDER))
    for bad, code in [(PAYMENT, "spiffe_id_not_allowed"), (ORDER + "/x", "spiffe_id_not_allowed"),
                      ("spiffe://nt2205.lab", "spiffe_id_not_allowed"),
                      ("spiffe://evil.lab/ns/shop/sa/order-svc", "trust_domain_mismatch")]:
        with pytest.raises(IdentityError) as ei:
            p.check(parse(bad))
        assert ei.value.code == code


def test_policy_rejects_foreign_ids_at_config_time():
    with pytest.raises(ValueError):
        PeerPolicy("nt2205.lab", ["spiffe://evil.lab/x"])


def test_leaf_profile(ca):
    cert, _ = ca.leaf(ORDER)
    check_leaf_profile(cert)
    assert str(from_certificate(cert)) == ORDER
    ca_leaf, _ = ca.leaf(ORDER, ca_flag=True)
    with pytest.raises(IdentityError):
        check_leaf_profile(ca_leaf)
    nosign, _ = ca.leaf(ORDER, ku_sign=False)
    with pytest.raises(IdentityError):
        check_leaf_profile(nosign)
    with pytest.raises(IdentityError) as ei:
        from_certificate(ca.ca)  # CA SPIRE: URI là ID trust domain, không phải workload
    assert ei.value.code == "spiffe_id_invalid"
