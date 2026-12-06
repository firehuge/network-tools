"""Test PKI helpers for the revocation / integrations tests: a throwaway CA, leaves with AIA/CRL-DP, a fake OCSP responder and CRL
publisher behind a fake fetcher. Synthetic data only; nothing touches the network."""
import datetime as dt

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import ocsp
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID, NameOID

NOW = lambda: dt.datetime.now(dt.timezone.utc)
OCSP_URL, CRL_URL = "http://ocsp.test.invalid", "http://crl.test.invalid/ca.crl"
DELTA_URL = "http://crl.test.invalid/ca+.crl"
PEM = serialization.Encoding.PEM


def pem(c) -> str:
    return c.public_bytes(PEM).decode()


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


class CA:
    def __init__(self, cn="Test Issuing CA"):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.name = name(cn)
        t = NOW()
        self.cert = (x509.CertificateBuilder().subject_name(self.name).issuer_name(self.name).public_key(self.key.public_key()).serial_number(1)
                     .not_valid_before(t - dt.timedelta(days=1)).not_valid_after(t + dt.timedelta(days=365))
                     .add_extension(x509.BasicConstraints(True, None), True).sign(self.key, hashes.SHA256()))

    def leaf(self, serial=4242, days=60, ocsp_url=OCSP_URL, crl_url=CRL_URL, cn="leaf.example.test", start=None):
        k = ec.generate_private_key(ec.SECP256R1())
        t = start or NOW()
        b = (x509.CertificateBuilder().subject_name(name(cn)).issuer_name(self.name).public_key(k.public_key()).serial_number(serial)
             .not_valid_before(t - dt.timedelta(hours=1)).not_valid_after(t + dt.timedelta(days=days))
             .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), False))
        if ocsp_url:
            b = b.add_extension(x509.AuthorityInformationAccess([x509.AccessDescription(AuthorityInformationAccessOID.OCSP, x509.UniformResourceIdentifier(ocsp_url))]), False)
        if crl_url:
            b = b.add_extension(x509.CRLDistributionPoints([x509.DistributionPoint([x509.UniformResourceIdentifier(crl_url)], None, None, None)]), False)
        return b.sign(self.key, hashes.SHA256())

    def delegated(self):
        k = ec.generate_private_key(ec.SECP256R1())
        t = NOW()
        c = (x509.CertificateBuilder().subject_name(name("Delegated OCSP Responder")).issuer_name(self.name).public_key(k.public_key()).serial_number(77)
             .not_valid_before(t - dt.timedelta(hours=1)).not_valid_after(t + dt.timedelta(days=10))
             .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.OCSP_SIGNING]), False).sign(self.key, hashes.SHA256()))
        return k, c

    def crl(self, revoked=(), last=None, nxt=None, key=None, reason=None, number=None, delta_of=None, freshest=None):
        t = NOW()
        b = x509.CertificateRevocationListBuilder().issuer_name(self.name).last_update(last or t - dt.timedelta(minutes=5)).next_update(nxt or t + dt.timedelta(days=1))
        for s in revoked:
            rb = x509.RevokedCertificateBuilder().serial_number(s).revocation_date(t - dt.timedelta(hours=2))
            if reason is not None:
                rb = rb.add_extension(x509.CRLReason(reason), False)
            b = b.add_revoked_certificate(rb.build())
        if number is not None:
            b = b.add_extension(x509.CRLNumber(number), False)
        if delta_of is not None:
            b = b.add_extension(x509.DeltaCRLIndicator(delta_of), True)
        if freshest:
            b = b.add_extension(x509.FreshestCRL([x509.DistributionPoint([x509.UniformResourceIdentifier(freshest)], None, None, None)]), False)
        return b.sign(key or self.key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)

    def ocsp(self, leaf, status=ocsp.OCSPCertStatus.GOOD, reason=None, nonce=None, echo_nonce=True, this_update=None, next_update=None, signer=None, resp_certs=None,
             wrong_serial_cert=None, responder_cert=None):
        t = NOW()
        rev_time = (t - dt.timedelta(hours=3)) if status == ocsp.OCSPCertStatus.REVOKED else None
        b = ocsp.OCSPResponseBuilder().add_response(cert=wrong_serial_cert or leaf, issuer=self.cert, algorithm=hashes.SHA1(), cert_status=status,
                                                    this_update=this_update or t - dt.timedelta(minutes=1), next_update=next_update or t + dt.timedelta(days=1),
                                                    revocation_time=rev_time, revocation_reason=reason if status == ocsp.OCSPCertStatus.REVOKED else None)
        b = b.responder_id(ocsp.OCSPResponderEncoding.HASH, responder_cert or self.cert)
        if nonce is not None and echo_nonce:
            b = b.add_extension(x509.OCSPNonce(nonce), False)
        if resp_certs:
            b = b.certificates(resp_certs)
        return b.sign(signer or self.key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


class FakeFetch:
    """get/post like revcheck.Fetcher. `routes` maps URL -> bytes | callable(request_bytes) -> bytes | Exception instance."""

    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def _go(self, url, data=None):
        self.calls.append(url)
        r = self.routes[url]
        if isinstance(r, Exception):
            raise r
        return r(data) if callable(r) else r

    def get(self, url):
        return self._go(url)

    def post(self, url, data, ctype):
        return self._go(url, data)

    def close(self):
        pass


def responder(ca, leaf, **kw):
    """OCSP responder that echoes the request nonce (unless echo_nonce=False)."""
    def go(data):
        req = ocsp.load_der_ocsp_request(data)
        try:
            n = req.extensions.get_extension_for_class(x509.OCSPNonce).value.nonce
        except x509.ExtensionNotFound:
            n = None
        return ca.ocsp(leaf, nonce=kw.pop("force_nonce", n) if "force_nonce" in kw else n, **{k: v for k, v in kw.items() if k != "force_nonce"})
    return go
