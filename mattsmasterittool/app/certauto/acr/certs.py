"""Keys, CSRs, parsing and the export formats devices ask for."""
import base64
import datetime as _dt
import hashlib
import secrets
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from . import levels as _levels

KEY_TYPES = tuple(_levels.LEVELS)  # level ids double as key types; rsa2048 is a flagged exception only (cryptopolicy)
_CURVES = {256: ec.SECP256R1, 384: ec.SECP384R1, 521: ec.SECP521R1}


def _mldsa():
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
        return mldsa
    except ImportError:
        raise ValueError("ML-DSA levels need a newer Python 'cryptography' package with ML-DSA support (47 or later; 51 is tested); "
                         "upgrade it or pick a classical level") from None


def new_key(key_type: str = "ec256"):
    lv = _levels.get(key_type)
    if lv.family == "ec":
        return ec.generate_private_key(_CURVES[lv.size]())
    if lv.family == "rsa":
        return rsa.generate_private_key(public_exponent=65537, key_size=lv.size)
    m = _mldsa()
    return {44: m.MLDSA44PrivateKey, 65: m.MLDSA65PrivateKey, 87: m.MLDSA87PrivateKey}[lv.size].generate()


def key_level(key) -> str:
    """Base level id for a key or public key (rsa<bits>, ec<bits>, mldsa<set>)."""
    pub = key.public_key() if hasattr(key, "public_key") else key
    if isinstance(pub, rsa.RSAPublicKey):
        return f"rsa{pub.key_size}"
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return f"ec{pub.curve.key_size}"
    n = type(pub).__name__.upper()
    for p in ("44", "65", "87"):
        if f"MLDSA{p}" in n:
            return f"mldsa{p}"
    raise ValueError(f"unsupported key type {type(pub).__name__}")


def key_pem(key) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def key_matches(cert_pem: bytes, key) -> bool:
    """True when the leaf certificate's public key is the public half of `key`."""
    pub = x509.load_pem_x509_certificate(cert_pem).public_key()
    fmt = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return pub.public_bytes(*fmt) == key.public_key().public_bytes(*fmt)


def load_key(pem: bytes):
    return serialization.load_pem_private_key(pem, password=None)


_HASHES = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}


def _sig_hash(key, level: str | None = None):
    """Digest for a CSR/cert signed by `key`: the level's hash, else SHA-384 for P-384, SHA-512 for P-521,
    SHA-256 otherwise. ML-DSA signs without a separate digest (None)."""
    if level:
        h = _levels.get(level).hash
        return _HASHES[h]() if h else None
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return hashes.SHA512() if key.curve.key_size >= 521 else hashes.SHA384() if key.curve.key_size >= 384 else hashes.SHA256()
    if isinstance(key, rsa.RSAPrivateKey):
        return hashes.SHA256()
    return None


def san_entries(names) -> list:
    """GeneralNames for a SAN extension: an IP address becomes an iPAddress entry, anything else a dNSName."""
    import ipaddress
    out = []
    for n in names:
        try:
            out.append(x509.IPAddress(ipaddress.ip_address(n.strip("[]"))))
        except ValueError:
            out.append(x509.DNSName(n))
    return out


def make_csr(key, common_name: str, sans: list[str], include_cn: bool = True, level: str | None = None) -> bytes:
    names = list(dict.fromkeys([common_name] + [s for s in sans if s]))
    b = x509.CertificateSigningRequestBuilder()
    if include_cn:
        b = b.subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
    else:
        b = b.subject_name(x509.Name([]))
    b = b.add_extension(x509.SubjectAlternativeName(san_entries(names)), critical=False)
    return b.sign(key, _sig_hash(key, level)).public_bytes(serialization.Encoding.PEM)


def split_pem_chain(pem: str | bytes) -> list[bytes]:
    if isinstance(pem, str):
        pem = pem.encode()
    out, cur = [], []
    for line in pem.splitlines(keepends=True):
        if b"-----BEGIN CERTIFICATE-----" in line:
            cur = [line]
        elif cur:
            cur.append(line)
            if b"-----END CERTIFICATE-----" in line:
                out.append(b"".join(cur))
                cur = []
    return out


@dataclass
class CertInfo:
    serial: str
    sha256: str
    not_before: _dt.datetime
    not_after: _dt.datetime
    subject: str
    issuer: str
    sans: list[str]

    @property
    def lifetime_days(self) -> float:
        return (self.not_after - self.not_before).total_seconds() / 86400


def info(cert_pem: bytes | str) -> CertInfo:
    if isinstance(cert_pem, str):
        cert_pem = cert_pem.encode()
    c = x509.load_pem_x509_certificate(split_pem_chain(cert_pem)[0])
    try:
        san = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        sans = san.get_values_for_type(x509.DNSName) + [str(i) for i in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        sans = []
    return CertInfo(serial=format(c.serial_number, "x"), sha256=c.fingerprint(hashes.SHA256()).hex(),
                    not_before=c.not_valid_before_utc, not_after=c.not_valid_after_utc,
                    subject=c.subject.rfc4514_string(), issuer=c.issuer.rfc4514_string(), sans=list(sans))


def fingerprint_der(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


def new_passphrase() -> str:
    # Letters and digits only: several device CLIs choke on symbols in import passwords.
    return secrets.token_urlsafe(18).replace("-", "a").replace("_", "b")


@dataclass
class Bundle:
    """Everything an adapter needs to install one certificate version."""
    name: str                 # device object name (versioned)
    cert_pem: bytes           # leaf only
    chain_pem: bytes          # intermediates (may be empty)
    key_pem: bytes            # unencrypted PKCS8 PEM; adapters must not log it
    label: str = ""

    @property
    def cert(self):
        return x509.load_pem_x509_certificate(self.cert_pem)

    @property
    def sha256(self) -> str:
        return self.cert.fingerprint(hashes.SHA256()).hex()

    @property
    def chain(self) -> list[x509.Certificate]:
        return [x509.load_pem_x509_certificate(p) for p in split_pem_chain(self.chain_pem)]

    def fullchain_pem(self) -> bytes:
        return self.cert_pem.rstrip(b"\n") + b"\n" + self.chain_pem

    def pkcs12(self, passphrase: str, legacy: bool = False, alias: str | None = None) -> bytes:
        """PKCS#12 with leaf, key and chain: PBES2 (PBKDF2-HMAC-SHA256, 600k rounds is overkill for a
        transient file; 100k used) + AES-256-CBC, HMAC-SHA256 MAC. legacy=True (3DES/SHA-1) only for a
        device that cannot read modern PKCS#12; callers must log that exception."""
        key = load_key(self.key_pem)
        if not isinstance(key, (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey)):
            raise ValueError("PKCS#12 cannot carry this key type (ML-DSA); use PEM with an encrypted PKCS#8 key")
        b = serialization.PrivateFormat.PKCS12.encryption_builder()
        if legacy:
            try:
                from ...fips import refuse_if_strict
                refuse_if_strict("legacy PKCS#12 (3DES / SHA-1)")
            except ImportError: pass   # ACR used outside MMIT
            legacy_hmac = getattr(hashes, 'SHA1')()
            enc = (b.kdf_rounds(2048).key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
                   .hmac_hash(legacy_hmac).build(passphrase.encode()))
        else:
            enc = (b.kdf_rounds(100_000).key_cert_algorithm(pkcs12.PBES.PBESv2SHA256AndAES256CBC)
                   .hmac_hash(hashes.SHA256()).build(passphrase.encode()))
        return pkcs12.serialize_key_and_certificates((alias or self.name).encode(), key, self.cert, self.chain or None, enc)

    def key_pem_encrypted(self, passphrase: str, traditional: bool = False) -> bytes:
        key = load_key(self.key_pem)
        fmt = serialization.PrivateFormat.TraditionalOpenSSL if traditional else serialization.PrivateFormat.PKCS8
        return key.private_bytes(serialization.Encoding.PEM, fmt, serialization.BestAvailableEncryption(passphrase.encode()))

    def key_pem_traditional(self) -> bytes:
        """Unencrypted 'BEGIN RSA/EC PRIVATE KEY' form some appliances want."""
        return load_key(self.key_pem).private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                                    serialization.NoEncryption())

    @staticmethod
    def b64_body(pem: bytes) -> str:
        """PEM body without the BEGIN/END lines, on one line (VyOS pki format)."""
        return "".join(l.strip() for l in pem.decode().splitlines() if l and not l.startswith("-----"))

    def cert_der_b64(self) -> str:
        return base64.b64encode(self.cert.public_bytes(serialization.Encoding.DER)).decode()
