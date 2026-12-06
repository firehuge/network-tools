"""Lab-only test CA. Issues short certificates from a private root kept encrypted in the ACR database.
Names objects and subjects with 'ACR Lab Test' so nobody mistakes them for production certificates."""
import datetime as _dt

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from ..certs import key_pem, load_key, new_key
from .base import Issued, Issuer


class LocalCaIssuer(Issuer):
    kind = "localca"

    def _ca(self):
        if not self.secret.get("ca_key"):
            k = new_key("ec256")
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, self.settings.get("ca_name", "ACR Lab Test CA")),
                              x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ACR lab test only")])
            now = _dt.datetime.now(_dt.timezone.utc)
            ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
                  .serial_number(x509.random_serial_number()).not_valid_before(now - _dt.timedelta(minutes=5))
                  .not_valid_after(now + _dt.timedelta(days=3650))
                  .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                  .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
                  .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), critical=False)
                  .sign(k, hashes.SHA256()))
            self.secret = {"ca_key": key_pem(k).decode(), "ca_cert": ca.public_bytes(serialization.Encoding.PEM).decode()}
            self._save(self.secret)
        return load_key(self.secret["ca_key"].encode()), x509.load_pem_x509_certificate(self.secret["ca_cert"].encode())

    def ca_pem(self) -> bytes:
        return self._ca()[1].public_bytes(serialization.Encoding.PEM)

    def issue(self, csr_pem, names, profile="", log=print) -> Issued:
        ca_key, ca = self._ca()
        csr = x509.load_pem_x509_csr(csr_pem)
        days = int(self.settings.get("days", 30))
        minutes = int(self.settings.get("minutes", 0) or 0)  # short-lived test certs (soak); overrides days
        life = _dt.timedelta(minutes=minutes) if minutes > 0 else _dt.timedelta(days=days)
        now = _dt.datetime.now(_dt.timezone.utc)
        cn = names[0]
        c = (x509.CertificateBuilder()
             .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
             .issuer_name(ca.subject).public_key(csr.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(now - _dt.timedelta(minutes=5)).not_valid_after(now + life)
             .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
             .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
             .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
             .add_extension(x509.KeyUsage(True, False, True, False, False, False, False, False, False), critical=True)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
             .sign(ca_key, hashes.SHA256()))
        log(f"lab test CA issued {cn} for {f'{minutes} minutes' if minutes > 0 else f'{days} days'}")
        return Issued(c.public_bytes(serialization.Encoding.PEM), ca.public_bytes(serialization.Encoding.PEM))
