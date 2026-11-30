import datetime as dt
import json

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app import ct, discovery, revocation


def _svc(cfg):
    from app.db import DB
    from app.service import Service
    from app.vault import Vault
    return Service(DB(cfg.db_path), Vault.from_settings(cfg), cfg)


def test_scan_scope_is_enforced():
    allow = discovery.allowed_networks("10.50.0.0/24")
    with pytest.raises(discovery.ScanRefused, match="off"):
        discovery.expand(["10.50.0.0/30"], [])
    with pytest.raises(discovery.ScanRefused, match="outside"):
        discovery.expand(["10.99.0.0/30"], allow)
    with pytest.raises(discovery.ScanRefused, match="outside"):
        discovery.expand(["10.0.0.0/8"], allow)
    assert discovery.expand(["10.50.0.80/32", "10.50.0.0/30"], allow) == ["10.50.0.80", "10.50.0.1", "10.50.0.2"]


def test_scan_marks_managed_and_rate_limits(cfg):
    svc = _svc(cfg)
    svc.add_issuer("lab", "localca", {"days": 30})
    cid = svc.add_cert("web", "lab", "web.example.test"); svc.issue(cid)
    sha = svc.latest_version(cid)["sha256"]

    def fake(h, p, s, t):
        if p != 443:
            raise OSError("closed")
        return {"sha256": sha if h.endswith(".1") else "ff" * 32, "subject": "x", "issuer": "y", "sans": [], "not_after": "2027-01-01T00:00:00+00:00", "self_signed": False}
    import time
    t0 = time.monotonic()
    r = discovery.scan(svc.db, ["10.50.0.0/30"], [443, 8443], rate=20, allow=discovery.allowed_networks("10.50.0.0/24"), grabber=fake)
    assert time.monotonic() - t0 >= (4 - 1) / 20 * 0.9  # 4 probes at 20/s
    assert r["probed"] == 4 and r["found"] == 2 and r["unmanaged"] == 1
    rows = {x["host"]: x for x in svc.db.q("SELECT * FROM discovered_endpoints")}
    assert rows["10.50.0.1"]["managed_cert"] == "web" and rows["10.50.0.2"]["managed"] == 0


def test_ct_flags_unknown_and_ack(cfg):
    svc = _svc(cfg)
    svc.add_issuer("lab", "localca", {"days": 30})
    cid = svc.add_cert("web", "lab", "web.example.test"); svc.issue(cid)
    serial = svc.latest_version(cid)["serial"]
    rows = [{"id": 1, "serial_number": serial, "issuer_name": "ACR", "common_name": "web.example.test", "name_value": "web.example.test", "not_before": "2026-11-01", "not_after": "2027-02-01"},
            {"id": 2, "serial_number": "0abc", "issuer_name": "Other CA", "common_name": "rogue.example.test", "name_value": "rogue.example.test", "not_before": "2026-11-02", "not_after": "2027-02-02"}]
    r = ct.check(svc.db, "example.test", rows)
    assert r["new"] == 2 and r["unknown_unacknowledged"] == 1 and r["unknown"][0]["cn"] == "rogue.example.test"
    assert ct.check(svc.db, "example.test", rows)["new"] == 0
    ct.ack(svc.db, r["unknown"][0]["id"], "expected: vendor appliance")
    assert ct.check(svc.db, "example.test", rows)["unknown_unacknowledged"] == 0


def _ca_and_leaf(revoked: bool):
    ck = ec.generate_private_key(ec.SECP256R1()); lk = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    cn = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])
    ca = (x509.CertificateBuilder().subject_name(cn).issuer_name(cn).public_key(ck.public_key()).serial_number(1)
          .not_valid_before(now).not_valid_after(now + dt.timedelta(days=30))
          .add_extension(x509.BasicConstraints(True, None), True).sign(ck, hashes.SHA256()))
    leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "l")])).issuer_name(cn)
            .public_key(lk.public_key()).serial_number(4242).not_valid_before(now).not_valid_after(now + dt.timedelta(days=10))
            .add_extension(x509.CRLDistributionPoints([x509.DistributionPoint([x509.UniformResourceIdentifier("http://crl.test/ca.crl")], None, None, None)]), False)
            .sign(ck, hashes.SHA256()))
    b = x509.CertificateRevocationListBuilder().issuer_name(cn).last_update(now).next_update(now + dt.timedelta(days=1))
    if revoked:
        b = b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(4242).revocation_date(now).build())
    crl = b.sign(ck, hashes.SHA256())
    pem = lambda c: c.public_bytes(serialization.Encoding.PEM)
    return pem(leaf), pem(ca), crl.public_bytes(serialization.Encoding.DER)


@pytest.mark.parametrize("revoked", [False, True])
def test_crl_check(revoked):
    leaf, ca, crl = _ca_and_leaf(revoked)
    revocation._CRL_CACHE.clear()
    cl = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, content=crl)))
    res = revocation.check(leaf, ca, cl)
    assert revocation.overall(res) == ("revoked" if revoked else "good") and res[0]["method"] == "crl"


def test_crl_with_bad_signature_is_not_trusted():
    leaf, ca, _ = _ca_and_leaf(False)
    _, _, other_crl = _ca_and_leaf(True)  # signed by a different CA key
    revocation._CRL_CACHE.clear()
    cl = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, content=other_crl)))
    assert revocation.check(leaf, ca, cl)[0]["status"] == "unknown"


def test_revoke_mark_only_and_unsupported(cfg):
    svc = _svc(cfg)
    svc.add_issuer("lab", "localca", {"days": 30})
    cid = svc.add_cert("web", "lab", "web.example.test"); svc.issue(cid)
    with pytest.raises(Exception, match="cannot revoke"):
        svc.revoke("web", "keyCompromise")
    r = svc.revoke("web", "keyCompromise", mark_only=True)
    assert r["revoked_at"] and svc.latest_version(cid)["revoke_reason"] == "keyCompromise"
    assert svc.revoke("web", "keyCompromise", mark_only=True)["already_revoked"]
    assert any(a["action"] == "cert.revoked" for a in svc.db.q("SELECT action FROM audit"))
    with pytest.raises(ValueError):
        svc.revoke("web", "because")


def test_ct_falls_back_to_certspotter(cfg):
    svc = _svc(cfg)

    def h(req):
        if req.url.host == "crt.sh":
            return httpx.Response(200, json=[{"id": 5, "serial_number": "01", "issuer_name": "X", "common_name": "y.example.test", "name_value": "y.example.test", "not_before": "a", "not_after": "b"}])
        return httpx.Response(200, json=[{"id": "77", "cert_sha256": "ab" * 32, "dns_names": ["x.example.test"], "issuer": {"friendly_name": "LE"},
                                          "not_before": "2026-11-01T00:00:00Z", "not_after": "2027-01-30T00:00:00Z"}])
    import app.ct as ctm
    orig = ctm.time.sleep; ctm.time.sleep = lambda s: None
    try:
        rows, src = ct.fetch("example.test", httpx.Client(transport=httpx.MockTransport(h)))
    finally:
        ctm.time.sleep = orig
    assert src == "certspotter" and rows[0]["common_name"] == "x.example.test"
    assert ct.check(svc.db, "example.test", rows)["unknown_unacknowledged"] == 1
