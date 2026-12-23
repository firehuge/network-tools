"""CSR signing for Certificate Automation (pure functions, no DB): Internal Lab CA, AD CS, and ACME (Let's Encrypt).

The Internal Lab CA is an ECDSA P-384 / SHA-384 root made per CA profile. Its private key is handed back to the caller
as PEM, and MMIT stores it encrypted with the vault key under DATA_DIR (never in git, never logged).
AD CS and ACME signers use the vendored ACR 1.0.2 issuers so private keys never leave MMIT (CSR-only enrollment)."""
import datetime as dt
import json

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


class SignerNotWired(Exception):
    """The CA profile is missing required configuration or credentials for automatic signing."""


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


class _DummyCfg:
    """Minimal config shim for vendored ACR issuers and DNS-01 providers."""
    def __init__(self, dns_timeout: int = 180, dns_poll: int = 5):
        self.dns_wait_timeout = dns_timeout
        self.dns_poll_interval = dns_poll
        self.dns_propagation_timeout = dns_timeout
        self.dns_check_resolvers = "1.1.1.1,8.8.8.8"
        self.acme_ca_bundle = ""
        self.acme_timeout = 30
        self.acme_email = ""
        self.acme_contact_email = ""
        self.winrm_timeout = 60
        self.adcs_timeout = 60
        self.route53_zone_id = ""
        self.aws_region = "us-east-1"
        self.aws_access_key_id = ""
        self.aws_secret_access_key = ""


def _csr_domains(csr_pem: bytes, fallback_cn: str = "") -> list[str]:
    csr = x509.load_pem_x509_csr(csr_pem)
    out: list[str] = []
    try:
        san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        for name in san.get_values_for_type(x509.DNSName):
            if name not in out:
                out.append(name)
    except x509.ExtensionNotFound:
        pass
    if not out:
        for attr in csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
            v = str(attr.value).strip()
            if v and v not in out:
                out.append(v)
    if not out and fallback_cn:
        out.append(fallback_cn.strip())
    return out


def sign_adcs(profile: dict, cert_row: dict, secret: dict | None = None, save_secret=None):
    """Sign a staged CSR via Microsoft AD CS (WinRM certreq -submit or HTTPS certsrv). Private key stays on MMIT."""
    st = json.loads(profile.get("settings") or "{}") if isinstance(profile.get("settings"), str) else dict(profile.get("settings") or {})
    sec = dict(secret or {})
    # Allow directory field to specify either WinRM host or certsrv URL
    if not st.get("jea_configuration") and st.get("configuration_name"):
        st["jea_configuration"] = st["configuration_name"]
    directory = (st.get("directory") or "").strip()
    if not st.get("transport"):
        st["transport"] = "web" if directory.startswith("http") else "winrm"
    if st["transport"] == "web" and directory and not st.get("url"):
        st["url"] = directory
    elif st["transport"] == "winrm" and directory and not st.get("host"):
        st["host"] = directory
    if not (st.get("host") or st.get("url")):
        raise SignerNotWired("AD CS profile needs a CA host (WinRM) or certsrv URL in Directory plus a vault credential (or use 'Upload signed certificate').")
    if not (sec.get("username") and sec.get("password")):
        raise SignerNotWired("AD CS signing requires a linked vault credential (username + password) with Enroll rights.")
    from .acr.issuers.adcs import AdcsIssuer
    issuer = AdcsIssuer(profile.get("name") or "adcs", st, sec, _DummyCfg(), save_secret or (lambda _d: None))
    csr_pem = cert_row["csr_pem"].encode() if isinstance(cert_row["csr_pem"], str) else cert_row["csr_pem"]
    domains = _csr_domains(csr_pem, cert_row.get("name") or "")
    issued = issuer.issue(csr_pem, domains)
    return issued.cert_pem, issued.chain_pem


def sign_acme(profile: dict, cert_row: dict, secret: dict | None = None, save_secret=None):
    """Sign a staged CSR via ACME v2 (Let's Encrypt staging/prod or RFC 8555 CA) with DNS-01. Private key stays on MMIT."""
    st = json.loads(profile.get("settings") or "{}") if isinstance(profile.get("settings"), str) else dict(profile.get("settings") or {})
    sec = dict(secret or {})
    directory = (st.get("directory") or "letsencrypt-staging").strip()
    st.setdefault("directory", directory)
    # Normalize either ACR schema (dns + dns_settings + dns_secret) or shorthand (dns_provider + dns dict)
    if st.get("dns_provider"):
        if isinstance(st.get("dns"), dict) and not st.get("dns_settings"):
            st["dns_settings"] = st["dns"]
        st["dns"] = st["dns_provider"]
    if isinstance(sec.get("dns"), dict) and not sec.get("dns_secret"):
        sec["dns_secret"] = sec["dns"]
    if not isinstance(st.get("dns"), str) or not st.get("dns"):
        raise SignerNotWired("ACME profile needs dns_provider/dns (route53, cloudflare, rfc2136, or acme-dns) and a vault credential (or use 'Upload signed certificate').")
    from .acr.issuers.acme_issuer import AcmeIssuer
    issuer = AcmeIssuer(profile.get("name") or "acme", st, sec, _DummyCfg(), save_secret or (lambda _d: None))
    csr_pem = cert_row["csr_pem"].encode() if isinstance(cert_row["csr_pem"], str) else cert_row["csr_pem"]
    domains = _csr_domains(csr_pem, cert_row.get("name") or "")
    issued = issuer.issue(csr_pem, domains)
    return issued.cert_pem, issued.chain_pem


# CA profile kind -> signer. 'internal' is handled by MMIT (needs the stored CA); 'manual' is the upload form.
HOOKS = {"acme": sign_acme, "adcs": sign_adcs}
