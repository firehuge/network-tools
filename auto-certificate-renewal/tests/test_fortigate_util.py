import datetime as dt

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from app import certs


def bundle(name):
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fgt.example.test")])
    now = dt.datetime.now(dt.timezone.utc)
    c = x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(x509.random_serial_number()) \
        .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=30)).sign(k, hashes.SHA256())
    return certs.Bundle(name, c.public_bytes(serialization.Encoding.PEM), b"", certs.key_pem(k))


def chained_bundle(name, basic_constraints=True, bc_critical=True):
    """Leaf signed by a throwaway root; the chain holds the root (what lab-ca / a one-tier AD CS returns)."""
    now = dt.datetime.now(dt.timezone.utc)
    rk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rn = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Root")])
    root = x509.CertificateBuilder().subject_name(rn).issuer_name(rn).public_key(rk.public_key()).serial_number(x509.random_serial_number()) \
        .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=60)) \
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True).sign(rk, hashes.SHA256())
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    b = x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fgt.example.test")])).issuer_name(rn) \
        .public_key(k.public_key()).serial_number(x509.random_serial_number()) \
        .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=30))
    if basic_constraints:
        b = b.add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=bc_critical)
    c = b.sign(rk, hashes.SHA256())
    return certs.Bundle(name, c.public_bytes(serialization.Encoding.PEM), root.public_bytes(serialization.Encoding.PEM), certs.key_pem(k))
