"""PAN-OS FIPS-CC install path: CA chain first (root first), leaf as PEM + encrypted PKCS#8, pre-change refusals;
non-FIPS keeps the PKCS#12 path."""
import datetime as dt
import xml.etree.ElementTree as ET

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from app.adapters.base import AdapterError
from app.adapters.panos import PanOS
from app.certs import Bundle


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(subject, key, issuer=None, issuer_key=None, ca=False, digest=None):
    now = dt.datetime.now(dt.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(_name(subject)).issuer_name(_name(issuer or subject))
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - dt.timedelta(minutes=1)).not_valid_after(now + dt.timedelta(days=30))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    return b.sign(issuer_key or key, digest or hashes.SHA256())


def _pem(c):
    return c.public_bytes(serialization.Encoding.PEM)


def _bundle(leaf_key=None, digest=None):
    rk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ik = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    root = _cert("Test Root", rk, ca=True)
    inter = _cert("Test Inter", ik, issuer="Test Root", issuer_key=rk, ca=True)
    lk = leaf_key or rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf = _cert("fw.example.com", lk, issuer="Test Inter", issuer_key=ik, digest=digest)
    key_pem = lk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return Bundle(name="acr-fw-20261130-v1", cert_pem=_pem(leaf), chain_pem=_pem(inter) + _pem(root), key_pem=key_pem), root, inter


class Fake:
    def __init__(self, mode="fips-cc"):
        self.mode, self.calls = mode, []

    def api(self, params=None, files=None, check=True):
        p = dict(params or {})
        if p.get("type") == "op":
            return ET.fromstring(f"<response status='success'><result><system><operational-mode>{self.mode}</operational-mode>"
                                 "</system></result></response>")
        if p.get("type") == "config":
            return ET.fromstring("<response status='success'><result/></response>")
        self.calls.append((p, files))
        return ET.fromstring("<response status='success'><result/></response>")


def mk(fake, **settings):
    ad = PanOS("fw", creds={"api_key": "k"}, settings={"admin": "acr", **settings}, log=lambda m: None)
    ad._api = fake.api
    return ad


def test_fips_imports_root_then_inter_then_pem_leaf_with_encrypted_pkcs8():
    b, root, inter = _bundle()
    f = Fake("fips-cc")
    mk(f).install(b)
    kinds = [(p["category"], p["format"]) for p, _ in f.calls]
    assert kinds == [("certificate", "pem"), ("certificate", "pem"), ("keypair", "pem")]
    assert f.calls[0][1]["file"][1] == _pem(root) and f.calls[1][1]["file"][1] == _pem(inter)
    p, files = f.calls[2]
    body = files["file"][1]
    assert b"BEGIN CERTIFICATE" in body and b"BEGIN ENCRYPTED PRIVATE KEY" in body
    assert b"BEGIN PRIVATE KEY" not in body
    key = serialization.load_pem_private_key(body[body.index(b"-----BEGIN ENCRYPTED"):], p["passphrase"].encode())
    assert key.public_key().public_numbers() == b.cert.public_key().public_numbers()


def test_encrypted_key_is_pbes2_aes():
    b, _, _ = _bundle()
    import base64
    pem = b.key_pem_encrypted("pw1234")
    der = base64.b64decode(b"".join(l for l in pem.splitlines() if l and not l.startswith(b"-----")))
    assert bytes.fromhex("2a864886f70d01050d") in der        # PBES2
    assert bytes.fromhex("2a864886f70d01050c") in der        # PBKDF2
    assert bytes.fromhex("6086480165030401") in der          # NIST AES arc


def test_non_fips_keeps_pkcs12_leaf_first():
    b, _, _ = _bundle()
    f = Fake("normal")
    mk(f).install(b)
    assert (f.calls[0][0]["category"], f.calls[0][0]["format"]) == ("keypair", "pkcs12")
    assert [p["category"] for p, _ in f.calls[1:]] == ["certificate", "certificate"]


def test_setting_overrides_detection_and_format():
    b, _, _ = _bundle()
    f = Fake("fips-cc")
    mk(f, fips_cc=False).install(b)
    assert f.calls[0][0]["format"] == "pkcs12"
    f2 = Fake("normal")
    mk(f2, import_format="pem").install(b)
    assert f2.calls[0][0]["format"] == "pem" and f2.calls[0][0]["category"] == "keypair"


def test_fips_refuses_weak_key_and_digest_before_any_change():
    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    b, _, _ = _bundle(leaf_key=weak)
    f = Fake("fips-cc")
    with pytest.raises(AdapterError, match="RSA key 1024"):
        mk(f).install(b)
    assert f.calls == []
    b2, _, _ = _bundle()
    real = b2.cert

    class Sha1Leaf:  # cryptography no longer signs with SHA-1; fake only the digest the check reads
        signature_hash_algorithm = hashes.SHA1()
        subject = real.subject

        def public_key(self):
            return real.public_key()
    f2 = Fake("fips-cc")
    ad = mk(f2)
    import unittest.mock as um
    with um.patch.object(Bundle, "cert", property(lambda self: Sha1Leaf())), pytest.raises(AdapterError, match="sha1"):
        ad.install(b2)
    assert f2.calls == []


def test_fips_accepts_ecdsa_p256_and_extra_root_first():
    b, root, inter = _bundle(leaf_key=ec.generate_private_key(ec.SECP256R1()))
    b = Bundle(name=b.name, cert_pem=b.cert_pem, chain_pem=_pem(inter), key_pem=b.key_pem)   # ACME-style: no root
    f = Fake("fips-cc")
    mk(f, extra_ca_pem=_pem(root).decode()).install(b)
    assert [c[1]["file"][1] for c in f.calls[:2]] == [_pem(root), _pem(inter)]
    assert f.calls[2][0]["format"] == "pem"
    assert PanOS.fips_problems(b) == []


def test_fips_refuses_cross_signed_top_without_root_before_any_change():
    b, root, inter = _bundle()
    b = Bundle(name=b.name, cert_pem=b.cert_pem, chain_pem=_pem(inter), key_pem=b.key_pem)   # issuer root not given
    f = Fake("fips-cc")
    with pytest.raises(AdapterError, match="Test Root"):
        mk(f).install(b)
    assert f.calls == []


def test_set_device_settings_merges_and_removes(svc):
    svc.add_device("fw", "panos", "192.0.2.1", settings={"admin": "acr"})
    assert svc.set_device_settings("fw", {"extra_ca_pem": "PEM", "fips_cc": True}) == {"admin": "acr", "extra_ca_pem": "PEM", "fips_cc": True}
    assert svc.set_device_settings("fw", {"fips_cc": None}) == {"admin": "acr", "extra_ca_pem": "PEM"}


def test_fips_pkcs12_rejection_gets_a_pem_hint():
    b, _, _ = _bundle()

    class Rej(Fake):
        def api(self, params=None, files=None, check=True):
            if (params or {}).get("category") == "keypair":
                from app.adapters.base import AdapterError as AE
                raise AE("PAN-OS: upload -> keypair -> format 'pkcs12' is not an allowed keyword")
            return super().api(params, files, check)
    with pytest.raises(AdapterError, match="no PKCS#12 import"):
        mk(Rej("fips-cc"), import_format="pkcs12").install(b)


def test_install_signed_imports_chain_root_first_before_the_leaf():
    """RS-121 (PAN-OS 12.1.9 FIPS-CC, live): a device-CSR leaf imported before its CAs is refused with
    "Certificate chain cannot be validated, required CAs not found"; root, then intermediate, then the leaf works."""
    b, root, inter = _bundle()
    f = Fake("fips-cc")
    mk(f).install_signed(b)
    names = [p["certificate-name"] for p, _ in f.calls]
    assert [p["category"] for p, _ in f.calls] == ["certificate", "certificate", "certificate"]
    assert f.calls[0][1]["file"][1] == _pem(root) and f.calls[1][1]["file"][1] == _pem(inter)
    assert names[-1] == b.name and names[0].startswith("acr-ca-") and names[1].startswith("acr-ca-")


def test_preflight_reports_operational_mode_for_the_crypto_badge():
    from app import fips_guidance as fg
    for mode in ("fips-cc", "normal"):
        ident = mk(Fake(mode)).preflight()
        assert ident.get("operational_mode") == mode
        assert fg.crypto_mode(ident, {})[0] == mode
