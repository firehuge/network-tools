import pytest

from app import certs
from app.adapters import REGISTRY, AdapterError


@pytest.mark.parametrize("kind", sorted(REGISTRY))
def test_capabilities_and_plan(kind):
    cls = REGISTRY[kind]
    assert cls.cap.kind == kind and cls.cap.status in ("live-verified", "docs-only", "simulated", "inferred") and cls.cap.limitations
    k = certs.new_key()
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID
    import datetime as dt
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x.test")])
    c = x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(1) \
        .not_valid_before(dt.datetime(2026, 1, 1)).not_valid_after(dt.datetime(2026, 2, 1)).sign(k, hashes.SHA256())
    b = certs.Bundle("acr-x-20260101-0000", c.public_bytes(serialization.Encoding.PEM), b"", certs.key_pem(k))
    a = cls("192.0.2.1", None, {}, {}, False, lambda m: None)
    steps = a.plan(b, {"type": cls.cap.bindings[0], "name": "p", "verify_port": 443})
    assert any("import" in s for s in steps) and any("rebind previous" in s for s in steps)
    with pytest.raises(AdapterError):
        a.guard_name("Default-Cert")
