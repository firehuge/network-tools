"""Generate & export: formats, policy (role, password, deny, FIPS-strict, legacy), CSR round trips, audit."""
import io
import zipfile

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.serialization import load_pem_private_key, pkcs12

from app import certs
from app.export import ExportDenied, Exporter

ADMIN = {"username": "a", "role": "admin", "teams": []}
OPER = {"username": "o", "role": "operator", "teams": []}
PW = "correct-horse-battery"


@pytest.fixture
def issued(svc):
    svc.add_issuer("lab", "localca", {"days": 30})
    cid = svc.add_cert("web", "lab", "web.example.test", ["www.example.test"])
    svc.issue(cid)
    return cid


def test_formats(svc, issued):
    ex = Exporter(svc)
    v = svc.latest_version(issued)
    _, pem, _, _ = ex.export(OPER, issued, "pem-cert")
    assert x509.load_pem_x509_certificate(pem).serial_number == int(v["serial"], 16)
    _, der, _, _ = ex.export(OPER, issued, "der")
    assert x509.load_der_x509_certificate(der).fingerprint(__import__("cryptography.hazmat.primitives.hashes", fromlist=["SHA256"]).SHA256()).hex() == v["sha256"]
    _, fc, _, _ = ex.export(OPER, issued, "fullchain")
    assert fc.count(b"BEGIN CERTIFICATE") == 2
    _, kp, _, _ = ex.export(ADMIN, issued, "pem-key", PW)
    assert b"ENCRYPTED PRIVATE KEY" in kp and load_pem_private_key(kp, PW.encode())
    _, p12, _, w = ex.export(ADMIN, issued, "pkcs12", PW)
    k, c, chain = pkcs12.load_key_and_certificates(p12, PW.encode())
    assert c and k and len(chain) == 1 and not w
    _, jp, _, _ = ex.export(ADMIN, issued, "java-pkcs12", PW)
    assert pkcs12.load_pkcs12(jp, PW.encode()).key is not None
    _, z, _, _ = ex.export(ADMIN, issued, "bundle-zip", PW)
    names = zipfile.ZipFile(io.BytesIO(z)).namelist()
    assert any(n.endswith(".pfx") for n in names) and "README.txt" in names
    _, lp, _, w = ex.export(ADMIN, issued, "pkcs12", PW, legacy=True)
    assert w and "LEGACY" in w[0] and pkcs12.load_key_and_certificates(lp, PW.encode())[0]
    acts = [r["action"] for r in svc.db.q("SELECT action FROM audit WHERE action LIKE 'cert.%export%'")]
    assert acts.count("cert.key_exported") == 5 and acts.count("cert.exported") == 3


def test_key_export_policy(svc, issued, monkeypatch):
    ex = Exporter(svc)
    with pytest.raises(ExportDenied):
        ex.export(OPER, issued, "pkcs12", PW)            # role
    with pytest.raises(ExportDenied):
        ex.export(ADMIN, issued, "pkcs12", "short")      # password
    svc.set_setting("key_export", "deny")
    with pytest.raises(ExportDenied):
        ex.export(ADMIN, issued, "pem-key", PW)
    assert ex.export(ADMIN, issued, "fullchain")[1]     # cert-only still works
    svc.set_setting("key_export", "allow")
    svc.set_setting("fips_strict", "on")
    with pytest.raises(ExportDenied):
        ex.export(ADMIN, issued, "pkcs12", PW)            # blocked in FIPS-strict
    svc.set_setting("key_export", "allow-fips")
    assert ex.export(ADMIN, issued, "pkcs12", PW)[1]
    with pytest.raises(ExportDenied):
        ex.export(ADMIN, issued, "pkcs12", PW, legacy=True)  # never 3DES in FIPS mode
    svc.set_setting("key_export_role", "approver")
    svc.set_setting("fips_strict", "off")
    assert ex.export({"username": "ap", "role": "approver", "teams": []}, issued, "pkcs12", PW)[1]


def test_csr_server_key_roundtrip(svc, issued, cfg):
    from app.issuers.localca import LocalCaIssuer
    ex = Exporter(svc)
    csr = ex.generate_csr(ADMIN, issued)
    r = x509.load_pem_x509_csr(csr)
    assert r.is_signature_valid
    ca = svc.issuer_obj(svc._cert(issued)["issuer_id"])
    out = ca.issue(csr, ["web.example.test", "www.example.test"])
    with pytest.raises(ValueError):
        ex.import_signed(ADMIN, issued, svc.latest_version(issued)["cert_pem"].encode())  # wrong key
    vid = ex.import_signed(ADMIN, issued, out.cert_pem + out.chain_pem)
    assert svc.latest_version(issued)["id"] == vid
    assert svc._cert(issued)["pending_key_enc"] is None


def test_sign_device_csr_checks_names_and_key(svc, issued):
    ex = Exporter(svc)
    key = certs.new_key("ec256")
    leaf, chain = ex.sign_device_csr(OPER, issued, certs.make_csr(key, "web.example.test", ["web.example.test"]))
    assert certs.key_matches(leaf, key) and b"BEGIN CERTIFICATE" in chain
    with pytest.raises(ValueError):
        ex.sign_device_csr(OPER, issued, certs.make_csr(key, "evil.example.test", ["evil.example.test"]))
    from cryptography.hazmat.primitives.asymmetric import rsa
    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    with pytest.raises(ValueError):
        ex.sign_device_csr(OPER, issued, certs.make_csr(weak, "web.example.test", ["web.example.test"]))


def test_web_export(cfg, tmp_path):
    import re
    from fastapi.testclient import TestClient
    from app.web import create_app
    app = create_app(cfg, start_scheduler=False)
    c = TestClient(app)
    c.post("/login", data={"username": "admin", "password": (tmp_path / "initial_admin_password").read_text().strip()})
    svc = app.state.svc
    svc.add_issuer("lab", "localca", {"days": 30})
    cid = svc.add_cert("web", "lab", "web.example.test")
    svc.issue(cid)
    page = c.get(f"/certs/{cid}/export").text
    assert "Upload instructions by device" in page and "panos" in page and "pkcs12" in page
    csrf = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
    r = c.post(f"/certs/{cid}/export", data={"csrf": csrf, "fmt": "fullchain"})
    assert r.status_code == 200 and b"BEGIN CERTIFICATE" in r.content and "attachment" in r.headers["content-disposition"]
    assert c.post(f"/certs/{cid}/export", data={"csrf": csrf, "fmt": "pkcs12", "password": "short"}).status_code == 403
    r = c.post(f"/certs/{cid}/export", data={"csrf": csrf, "fmt": "pkcs12", "password": "correct-horse-battery", "legacy": "on"})
    assert r.status_code == 200 and "LEGACY" in r.headers.get("x-acr-warning", "")
    assert c.post(f"/certs/{cid}/export", data={"csrf": "bad", "fmt": "fullchain"}).status_code == 400
    assert "BEGIN CERTIFICATE REQUEST" in c.post(f"/certs/{cid}/csr", data={"csrf": csrf}).text
