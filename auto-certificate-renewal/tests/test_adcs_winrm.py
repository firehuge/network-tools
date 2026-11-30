import base64
import datetime as dt
import json

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID

from app.certs import make_csr, new_key
from app.issuers import adcs
from app.issuers.base import PendingIssue


def _ca():
    k = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Root")])
    now = dt.datetime.now(dt.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(1)
         .not_valid_before(now).not_valid_after(now + dt.timedelta(days=30))
         .add_extension(x509.BasicConstraints(ca=True, path_length=None), True).sign(k, hashes.SHA256()))
    return k, c


class FakeSession:
    def __init__(self, ca, pending=False):
        self.ca, self.pending, self.scripts = ca, pending, []

    def run_ps(self, script):
        self.scripts.append(script)
        k, cac = self.ca
        if "-ping" in script:
            out = "CertUtil: -ping command completed successfully. Server \"X\" ICertRequest2 interface is alive"
        elif self.pending and "-submit" in script:
            out = json.dumps({"out": 'RequestId: 7\r\nCertificate request is pending: Taken Under Submission', "id": "7", "cer": "", "p7b": ""})
        else:
            pem = script.split("WriteAllText(\"$d\\r.csr\", '")[1].split("')")[0] if "-submit" in script else self.last_csr
            self.last_csr = pem
            csr = x509.load_pem_x509_csr(pem.encode())
            now = dt.datetime.now(dt.timezone.utc)
            leaf = (x509.CertificateBuilder().subject_name(csr.subject).issuer_name(cac.subject).public_key(csr.public_key())
                    .serial_number(99).not_valid_before(now).not_valid_after(now + dt.timedelta(days=10)).sign(k, hashes.SHA256()))
            p7 = pkcs7.serialize_certificates([leaf, cac], serialization.Encoding.DER)
            out = json.dumps({"out": "RequestId: 8\r\nCertificate retrieved(Issued) Issued", "id": "8",
                              "cer": base64.b64encode(leaf.public_bytes(serialization.Encoding.PEM)).decode(),
                              "p7b": base64.b64encode(p7).decode()})
        return type("R", (), {"status_code": 0, "std_out": out.encode(), "std_err": b""})()


def _issuer(monkeypatch, sess):
    saved = {}
    i = adcs.AdcsIssuer("adcs", {"transport": "winrm", "host": "ca", "ca_config": "ca.ad.example\\Lab CA", "template": "ACRDevice",
                                 "winrm_cert_sha256": "ab"}, {"username": "AD\\svc", "password": "p"}, None, saved.update)
    monkeypatch.setattr(i, "_winrm", lambda: sess)
    return i, saved


def test_adcs_winrm_issue_and_chain(monkeypatch):
    sess = FakeSession(_ca())
    i, _ = _issuer(monkeypatch, sess)
    csr = make_csr(new_key("rsa3072"), "pa440.ad.example", ["pa440.ad.example"])
    out = i.issue(csr, ["pa440.ad.example"], log=lambda m: None)
    assert b"BEGIN CERTIFICATE" in out.cert_pem and out.chain_pem.count(b"BEGIN CERTIFICATE") == 1
    s = sess.scripts[-1]
    assert "certreq.exe -submit -q -config 'ca.ad.example\\Lab CA' -attrib 'CertificateTemplate:ACRDevice'" in s
    assert '"$d\\r.csr"' in s and "PRIVATE KEY" not in s
    assert i.check()["ok"]


def test_adcs_winrm_pending_then_retrieve(monkeypatch):
    sess = FakeSession(_ca(), pending=True)
    i, saved = _issuer(monkeypatch, sess)
    csr = make_csr(new_key("rsa3072"), "x.ad.example", ["x.ad.example"])
    try:
        i.issue(csr, ["x.ad.example"], log=lambda m: None)
        assert False
    except PendingIssue as e:
        assert e.request_id == "7" and saved["pending"]["x.ad.example"] == "7"
    sess.pending = False
    sess.last_csr = csr.decode()
    out = i.issue(csr, ["x.ad.example"], log=lambda m: None)
    assert b"BEGIN CERTIFICATE" in out.cert_pem and "certreq.exe -retrieve -q" in sess.scripts[-1] and " 7 " in sess.scripts[-1]
