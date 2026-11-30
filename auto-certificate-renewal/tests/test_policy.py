import datetime as dt

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from app import certs, cryptopolicy


def _selfsigned(key, algo, days=30, start=None):
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x.test")])
    start = start or dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1)
    return x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(key.public_key()).serial_number(1) \
        .not_valid_before(start).not_valid_after(start + dt.timedelta(days=days)).sign(key, algo).public_bytes(serialization.Encoding.PEM)


def test_key_policy(svc):
    assert cryptopolicy.check_key_type("ec256") is None
    with pytest.raises(ValueError):
        cryptopolicy.check_key_type("rsa2048")
    assert "exception" in cryptopolicy.check_key_type("rsa2048", allow_exception=True)
    svc.add_issuer("lab", "localca", {})
    with pytest.raises(ValueError):
        svc.add_cert("old", "lab", "old.test", key_type="rsa2048")
    cid = svc.add_cert("old", "lab", "old.test", key_type="rsa2048", key_exception="legacy appliance")
    assert svc.db.q("SELECT key_exception FROM certificates WHERE id=?", (cid,), one=True)["key_exception"] == "legacy appliance"


def test_assess_flags_weak_and_sha1():
    k = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    f = cryptopolicy.assess_cert(_selfsigned(k, hashes.SHA256()))
    assert any("RSA-1024" in x for x in f) and any("self-signed" in x for x in f)
    # this cryptography build refuses to make SHA-1 signatures at all, so check the field-based path
    f = cryptopolicy.assess_fields("RSA 2048", "sha1", "2020-01-01T00:00:00+00:00")
    assert any("SHA1" in x for x in f) and "expired" in f and any("RSA-2048" in x for x in f)
    good = certs.new_key("ec256")
    assert cryptopolicy.assess_cert(_selfsigned(good, hashes.SHA256()), public=False) == ["self-signed (browsers and automation cannot validate it)"]


def test_cabf_schedule():
    assert cryptopolicy.cabf_max_days(dt.date(2026, 1, 1)) == 398
    assert cryptopolicy.cabf_max_days(dt.date(2026, 3, 15)) == 200
    assert cryptopolicy.cabf_max_days(dt.date(2027, 6, 1)) == 100
    assert cryptopolicy.cabf_max_days(dt.date(2029, 3, 15)) == 47


def test_pkcs12_is_modern():
    k = certs.new_key()
    b = certs.Bundle("acr-x-1", _selfsigned(k, hashes.SHA256()), b"", certs.key_pem(k))
    blob = b.pkcs12("pw")
    assert pkcs12.load_pkcs12(blob, b"pw").key is not None
    # PBES2 OID 1.2.840.113549.1.5.13 and AES-256-CBC OID 2.16.840.1.101.3.4.1.42 appear; 3DES OID does not
    assert bytes.fromhex("2a864886f70d01050d") in blob and bytes.fromhex("2a864886f70d0307") not in blob
    assert bytes.fromhex("6086480165030401") in blob


def test_vault_aes_gcm(svc):
    t = svc.vault.seal("secret")
    assert t.startswith("v3:") and svc.vault.open(t) == b"secret"
    with pytest.raises(ValueError):
        svc.vault.open(t[:-4] + "AAAA")


def test_self_test_passes():
    assert cryptopolicy.self_test()["ok"]
    assert cryptopolicy.client_context(False).minimum_version.name == "TLSv1_2"
