from cryptography.hazmat.primitives.serialization import load_pem_private_key, pkcs12

from app import certs
from app.issuers.localca import LocalCaIssuer


def _bundle(cfg):
    iss = LocalCaIssuer("lab", {"days": 30}, {}, cfg, lambda s: None)
    key = certs.new_key("ec256")
    out = iss.issue(certs.make_csr(key, "a.example.test", ["a.example.test", "b.example.test"]), ["a.example.test", "b.example.test"])
    return certs.Bundle("acr-a-20260101-0000", out.cert_pem, out.chain_pem, certs.key_pem(key))


def test_bundle_formats(cfg):
    b = _bundle(cfg)
    ci = certs.info(b.cert_pem)
    assert ci.sans == ["a.example.test", "b.example.test"] and 29 < ci.lifetime_days < 31
    for legacy in (False, True):
        k, c, extra = pkcs12.load_key_and_certificates(b.pkcs12("pw123", legacy=legacy), b"pw123")
        assert c.fingerprint(__import__("cryptography.hazmat.primitives.hashes", fromlist=["SHA256"]).SHA256()).hex() == b.sha256
        assert len(extra) == 1
    named = pkcs12.load_pkcs12(b.pkcs12("pw123", alias="web"), b"pw123")
    assert named.cert.friendly_name == b"web"
    assert load_pem_private_key(b.key_pem_encrypted("pw", traditional=True), b"pw")
    assert b"BEGIN EC PRIVATE KEY" in b.key_pem_traditional()
    assert "BEGIN" not in b.b64_body(b.cert_pem) and len(certs.split_pem_chain(b.fullchain_pem())) == 2


def test_rsa_and_object_name():
    from app.util import object_name
    assert certs.new_key("rsa3072").key_size == 3072
    n = object_name("acr", "PA440 mgmt cert with a very long label")
    assert n.startswith("acr-pa440-mgmt") and len(n) <= 31


def test_localca_minutes_for_short_lived_soak_certs(cfg):
    from app.issuers.localca import LocalCaIssuer
    from app import certs as C
    iss = LocalCaIssuer("lab", {"days": 30, "minutes": 40}, {}, cfg, lambda s: None)
    key = C.new_key("ec256")
    out = iss.issue(C.make_csr(key, "soak.example.test", ["soak.example.test"]), ["soak.example.test"])
    ci = C.info(out.cert_pem)
    life = (ci.not_after - ci.not_before).total_seconds() / 60
    assert 44 <= life <= 46  # 40 minutes + 5 minutes backdated not_before
