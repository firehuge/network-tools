"""CSR signing for Certificate Automation (pure functions, no DB): the built-in Internal Lab CA and the signer hooks.

The Internal Lab CA is an ECDSA P-384 / SHA-384 root made per CA profile. Its private key is handed back to the caller
as PEM, and MMIT stores it encrypted with the vault key under DATA_DIR (never in git, never logged)."""
import datetime as dt

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


class SignerNotWired(Exception):
    """The CA type has no automatic signer in MMIT yet: use the manual signed-certificate upload."""


def new_ca(name, years=5):
    k = ec.generate_private_key(ec.SECP384R1())
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name[:64]), x509.NameAttribute(NameOID.ORGANIZATION_NAME, "MMIT Certificate Automation")])
    t = dt.datetime.now(dt.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(t - dt.timedelta(minutes=5)).not_valid_after(t + dt.timedelta(days=365 * years))
         .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
         .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), False).sign(k, hashes.SHA384()))
    kp = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return kp, c.public_bytes(serialization.Encoding.PEM)


def _digest(pub):
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return hashes.SHA512() if pub.curve.key_size >= 521 else hashes.SHA384() if pub.curve.key_size >= 384 else hashes.SHA256()
    if isinstance(pub, rsa.RSAPublicKey):
        return hashes.SHA384() if pub.key_size >= 3072 else hashes.SHA256()
    raise ValueError("the Internal Lab CA signs RSA or ECDSA requests only")


def sign_csr(ca_key_pem, ca_cert_pem, csr_pem, days=90):
    """Leaf for a CSR: subject and SANs from the CSR (signature checked), serverAuth, signed with the CA's SHA-384."""
    csr = x509.load_pem_x509_csr(csr_pem if isinstance(csr_pem, bytes) else csr_pem.encode())
    if not csr.is_signature_valid:
        raise ValueError("the CSR signature does not verify")
    pub = csr.public_key()
    _digest(pub)
    ck = serialization.load_pem_private_key(ca_key_pem, None)
    cc = x509.load_pem_x509_certificate(ca_cert_pem)
    t = dt.datetime.now(dt.timezone.utc)
    days = max(1, min(int(days), 397))
    b = (x509.CertificateBuilder().subject_name(csr.subject).issuer_name(cc.subject).public_key(pub)
         .serial_number(x509.random_serial_number()).not_valid_before(t - dt.timedelta(minutes=5)).not_valid_after(t + dt.timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
         .add_extension(x509.KeyUsage(True, False, isinstance(pub, rsa.RSAPublicKey), False, False, False, False, False, False), True)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ck.public_key()), False))
    try:
        b = b.add_extension(csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value, False)
    except x509.ExtensionNotFound:
        pass
    leaf = b.sign(ck, hashes.SHA384())
    return leaf.public_bytes(serialization.Encoding.PEM), cc.public_bytes(serialization.Encoding.PEM)


def not_wired(kind):
    def _f(*_a, **_k):
        raise SignerNotWired({"adcs": "AD CS", "acme": "ACME"}.get(kind, kind) + " signing is not automated in MMIT yet. Submit the CSR to that CA, "
                             "then use 'Upload signed certificate' on the staged certificate.")
    return _f


# CA profile kind -> signer. 'internal' is handled by MMIT (needs the stored CA); 'manual' is the upload form.
HOOKS = {"acme": not_wired("acme"), "adcs": not_wired("adcs")}
