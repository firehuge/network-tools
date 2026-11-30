"""Inferred CA issuers and ACME presets: mocked API checks only (no real CA was contacted)."""
import base64
import json

import httpx
import pytest
from cryptography.hazmat.primitives import serialization

from app import certs
from app.issuers import IssuerError, PendingIssue, build
from app.issuers.acme_issuer import DIRECTORIES, EAB_REQUIRED, AcmeIssuer
from app.issuers.localca import LocalCaIssuer
from app.policy import issuer_type


@pytest.fixture
def signed(cfg):
    ca = LocalCaIssuer("lab", {"days": 30}, {}, cfg, lambda s: None)
    key = certs.new_key("ec256")
    csr = certs.make_csr(key, "a.example.test", ["a.example.test", "b.example.test"])
    out = ca.issue(csr, ["a.example.test", "b.example.test"])
    return csr, out


def mock(routes, calls):
    def h(req):
        calls.append((req.method, req.url.path, req.content.decode() if req.content else ""))
        for (m, frag), resp in routes.items():
            if req.method == m and frag in req.url.path:
                st, body = resp() if callable(resp) else resp
                return httpx.Response(st, content=body) if isinstance(body, bytes) else httpx.Response(st, json=body)
        return httpx.Response(404, json={})
    return httpx.MockTransport(h)


def mk(kind, cfg, settings, secret, routes, calls):
    saved = {}
    return build(kind, "x", {"url": "https://ca.example.test", "_transport": mock(routes, calls), **settings}, secret, cfg, saved.update), saved


def test_vault_pki_sign(cfg, signed):
    csr, out = signed
    calls = []
    iss, _ = mk("vault-pki", cfg, {"role": "web"}, {"token": "t"},
                {("POST", "/v1/pki/sign/web"): (200, {"data": {"certificate": out.cert_pem.decode(), "ca_chain": [out.chain_pem.decode()], "serial_number": "1"}})}, calls)
    got = iss.issue(csr, ["a.example.test", "b.example.test"])
    assert got.cert_pem == out.cert_pem and b"BEGIN CERTIFICATE" in got.chain_pem
    body = json.loads(calls[0][2])
    assert body["csr"].startswith("-----BEGIN CERTIFICATE REQUEST") and body["alt_names"] == "b.example.test"


def test_digicert_pending_then_collect(cfg, signed):
    csr, out = signed
    calls, state = [], {"status": "pending"}
    routes = {("POST", "/services/v2/order/certificate/ssl_basic"): (201, {"id": 42}),
              ("GET", "/services/v2/order/certificate/42"): lambda: (200, {"status": state["status"], "certificate": {"id": 7}}),
              ("GET", "/certificate/7/download/format/pem_all"): (200, out.cert_pem + out.chain_pem)}
    iss, saved = mk("digicert", cfg, {"organization_id": 1}, {"api_key": "k"}, routes, calls)
    with pytest.raises(PendingIssue):
        iss.issue(csr, ["a.example.test"])
    assert saved["pending"] == {"a.example.test": 42}
    state["status"] = "issued"
    got = iss.issue(csr, ["a.example.test"])
    assert got.cert_pem.strip() == out.cert_pem.strip()
    assert sum(1 for m, p, _ in calls if m == "POST") == 1  # no second order


def test_sectigo_collect_400_is_pending(cfg, signed):
    csr, out = signed
    calls = []
    iss, saved = mk("sectigo", cfg, {"org_id": 1, "cert_type": 224, "customer_uri": "c"}, {"login": "l", "password": "p"},
                    {("POST", "/api/ssl/v1/enroll"): (200, {"sslId": 9}), ("GET", "/collect/9/x509CO"): (400, {"code": -1400})}, calls)
    with pytest.raises(PendingIssue):
        iss.issue(csr, ["a.example.test"])
    assert saved["pending"]["a.example.test"] == 9


def test_ejbca_and_keyfactor(cfg, signed):
    csr, out = signed
    der = lambda p: base64.b64encode(certs.x509.load_pem_x509_certificate(p).public_bytes(serialization.Encoding.DER)).decode()  # noqa: E731
    calls = []
    iss, _ = mk("ejbca", cfg, {"ca_name": "Issuing"}, {}, {("POST", "/pkcs10enroll"): (201, {"certificate": der(out.cert_pem), "certificate_chain": [der(out.chain_pem)]})}, calls)
    assert iss.issue(csr, ["a.example.test"]).cert_pem.strip() == out.cert_pem.strip()
    iss, _ = mk("keyfactor", cfg, {"ca": "ca\\x", "template": "Web"}, {"username": "u", "password": "p"},
                {("POST", "/KeyfactorAPI/Enrollment/CSR"): (200, {"CertificateInformation": {"RequestDisposition": "ISSUED", "Certificates": [out.cert_pem.decode(), out.chain_pem.decode()]}})}, calls)
    assert iss.issue(csr, ["a.example.test"]).cert_pem.strip() == out.cert_pem.strip()


def test_aws_pca_with_stub(cfg, signed):
    csr, out = signed
    import boto3
    from botocore.stub import Stubber
    c = boto3.client("acm-pca", region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="y")
    st = Stubber(c)
    arn = "arn:aws:acm-pca:us-east-1:111122223333:certificate-authority/abc"
    st.add_response("issue_certificate", {"CertificateArn": arn + "/certificate/def"})
    st.add_response("get_certificate", {"Certificate": out.cert_pem.decode(), "CertificateChain": out.chain_pem.decode()})
    st.activate()
    iss = build("aws-pca", "p", {"ca_arn": arn, "_client": c}, {}, cfg, lambda s: None)
    assert iss.issue(csr, ["a.example.test"]).cert_pem == out.cert_pem


def test_acme_presets_and_eab_required(cfg):
    for k in EAB_REQUIRED:
        assert k in DIRECTORIES
    iss = AcmeIssuer("z", {"directory": "zerossl"}, {}, cfg, lambda s: None)
    assert iss.directory_url == "https://acme.zerossl.com/v2/DV90"
    assert issuer_type("acme", {"directory": "google-staging"}) == "public-acme-test"
    assert issuer_type("acme", {"directory": "https://ca.internal/acme/acme/directory", "private": True}) == "private-ca"
    assert issuer_type("vault-pki", {}) == "private-ca" and issuer_type("digicert", {}) == "public-ca"


def test_service_reuses_pending_key(svc, cfg, monkeypatch):
    """A pending CA request must be collected with the key it was requested with."""
    from app.issuers.localca import LocalCaIssuer
    from app.issuers import base
    calls = {"n": 0, "csr": None}
    real = LocalCaIssuer.issue

    def fake(self, csr_pem, names, profile="", log=print):
        calls["n"] += 1
        if calls["n"] == 1:
            calls["csr"] = csr_pem
            raise PendingIssue("waiting", "1")
        return real(self, calls["csr"], names, profile, log)  # CA signs the ORIGINAL request
    monkeypatch.setattr(LocalCaIssuer, "issue", fake)
    svc.add_issuer("lab2", "localca", {"days": 30})
    cid = svc.add_cert("p", "lab2", "p.example.test")
    assert svc.issue(cid) is None
    assert svc.issue(cid)  # key matched, version stored
    assert svc.db.q("SELECT pending_key_enc FROM certificates WHERE id=?", (cid,), one=True)["pending_key_enc"] is None
