"""ACME issuer (Let's Encrypt staging/production, or any RFC 8555 CA) using DNS-01.

Built on the `acme` library maintained by the EFF Certbot team (Apache-2.0). It already supports ACME
profiles (RFC draft, Let's Encrypt `classic`/`tlsserver`/`shortlived`), ARI renewal info (RFC 9773) and
External Account Binding (for CAs such as Sectigo, DigiCert, ZeroSSL, Google Trust Services).
"""
import datetime as _dt
import json

import josepy as jose
from acme import challenges, client, errors, messages
from cryptography.hazmat.primitives.asymmetric import rsa

from .. import dns as dnsprov
from ..dns.route53 import wait_public
from .base import Issued, Issuer, IssuerError, renew_at_default
from ..certs import split_pem_chain

DIRECTORIES = {
    "letsencrypt-staging": "https://acme-staging-v02.api.letsencrypt.org/directory",
    "letsencrypt": "https://acme-v02.api.letsencrypt.org/directory",
    # Public ACME CAs (docs/CA-PROVIDERS.md). Only Let's Encrypt is live-verified; the rest are untested presets.
    "zerossl": "https://acme.zerossl.com/v2/DV90",
    "google": "https://dv.acme-v02.api.pki.goog/directory",
    "google-staging": "https://dv.acme-v02.test-api.pki.goog/directory",
    "buypass": "https://api.buypass.com/acme/directory",
    "buypass-staging": "https://api.test4.buypass.no/acme/directory",
    "sslcom-rsa": "https://acme.ssl.com/sslcom-dv-rsa",
    "sslcom-ecc": "https://acme.ssl.com/sslcom-dv-ecc",
    "digicert": "https://acme.digicert.com/v2/acme/directory/",
}
# These CAs refuse new accounts without External Account Binding (eab_kid setting + eab_hmac secret).
EAB_REQUIRED = {"zerossl", "google", "google-staging", "sslcom-rsa", "sslcom-ecc", "digicert"}
LIVE_VERIFIED = {"letsencrypt", "letsencrypt-staging"}
USER_AGENT = "auto-certificate-renewal"


def _has(directory, field) -> bool:
    try:
        directory[field]
        return True
    except KeyError:
        return False


class AcmeIssuer(Issuer):
    kind = "acme"

    @property
    def directory_url(self):
        d = self.settings.get("directory", "letsencrypt-staging")
        return DIRECTORIES.get(d, d)

    def _net(self, key):
        verify = self.settings.get("ca_bundle") or self.cfg.acme_ca_bundle or True
        net = client.ClientNetwork(key, user_agent=USER_AGENT, verify_ssl=verify)
        return net

    def _client(self, log=print) -> client.ClientV2:
        if not self.secret.get("account_key"):
            k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            self.secret["account_key"] = jose.JWKRSA(key=k).json_dumps()
            self._save(self.secret)
        key = jose.JWKRSA.json_loads(self.secret["account_key"])
        net = self._net(key)
        directory = messages.Directory.from_json(net.get(self.directory_url).json())
        acme = client.ClientV2(directory, net)
        regr_json = self.secret.get("regr")
        if regr_json:
            net.account = messages.RegistrationResource.json_loads(regr_json)
            return acme
        email = self.settings.get("email") or self.cfg.acme_contact_email
        kw = {"terms_of_service_agreed": True}
        if email:
            kw["email"] = email
        if self.settings.get("directory") in EAB_REQUIRED and not (self.settings.get("eab_kid") and self.secret.get("eab_hmac")):
            raise IssuerError(f"{self.settings['directory']} needs External Account Binding: set settings.eab_kid and the eab_hmac secret "
                              "(from the CA's dashboard / API; Google: `gcloud publicca external-account-keys create`)")
        if self.settings.get("eab_kid") and self.secret.get("eab_hmac"):
            kw["external_account_binding"] = messages.ExternalAccountBinding.from_data(
                key.public_key(), self.settings["eab_kid"], self.secret["eab_hmac"], directory)
        regr = acme.new_account(messages.NewRegistration.from_data(**kw))
        self.secret["regr"] = regr.json_dumps()
        self._save(self.secret)
        log(f"acme: registered account at {self.directory_url}")
        return acme

    def _dns(self):
        return dnsprov.build(self.settings.get("dns", "route53"), self.settings.get("dns_settings", {}), self.secret.get("dns_secret"), self.cfg)

    def check(self) -> dict:
        acme = self._client()
        meta = acme.directory.meta
        profiles = dict(getattr(meta, "profiles", None) or {})
        out = {"ok": True, "directory": self.directory_url, "ari": _has(acme.directory, "renewalInfo"),
               "profiles": sorted(profiles)}
        out["dns"] = self._dns().check()
        return out

    def issue(self, csr_pem, names, profile="", log=print) -> Issued:
        acme = self._client(log)
        dns = self._dns()
        try:
            order = acme.new_order(csr_pem, profile=profile or self.settings.get("profile") or None)
        except errors.Error as e:
            raise IssuerError(f"new order failed: {e}") from e
        records, to_answer = [], []
        for authz in order.authorizations:
            if authz.body.status == messages.STATUS_VALID:
                continue  # reused authorization
            dom = authz.body.identifier.value
            ch = next((c for c in authz.body.challenges if isinstance(c.chall, challenges.DNS01)), None)
            if ch is None:
                raise IssuerError(f"CA offered no dns-01 challenge for {dom}")
            resp, validation = ch.response_and_validation(acme.net.key)
            records.append((ch.chall.validation_domain_name(dom), validation))
            to_answer.append((ch, resp))
        try:
            if records:
                dns.set_txt(records, log=log)
                resolvers = [r for r in (self.settings.get("check_resolvers") or self.cfg.dns_check_resolvers or "").split(",") if r]
                wait_public(records, resolvers, log=log)
                for ch, resp in to_answer:
                    acme.answer_challenge(ch, resp)
                log(f"acme: answered {len(to_answer)} dns-01 challenge(s)")
            deadline = _dt.datetime.now() + _dt.timedelta(seconds=int(self.settings.get("timeout", 300)))
            try:
                order = acme.poll_and_finalize(order, deadline=deadline)
            except errors.ValidationError as e:
                details = "; ".join(f"{a.body.identifier.value}: {c.error}" for a in e.failed_authzrs
                                    for c in a.body.challenges if c.error)
                raise IssuerError(f"validation failed: {details or e}") from e
            except errors.TimeoutError as e:
                raise IssuerError("CA did not finish the order in time") from e
        finally:
            if records:
                dns.clear_txt(records, log=log)
        parts = split_pem_chain(order.fullchain_pem)
        log(f"acme: issued, {len(parts) - 1} intermediate(s)")
        return Issued(parts[0], b"".join(parts[1:]))

    def revoke(self, cert_pem: bytes, reason: str = "unspecified", log=print):
        """RFC 8555 section 7.6 revocation, signed with the ACME account key."""
        from cryptography import x509
        from ..revocation import REASONS
        acme = self._client(log)
        cert = x509.load_pem_x509_certificate(cert_pem)
        try:
            acme.revoke(cert, REASONS.get(reason, 0))
        except TypeError:
            acme.revoke(jose.ComparableX509(cert), REASONS.get(reason, 0))  # older acme library
        log(f"acme: revoked serial {cert.serial_number:x} ({reason})")

    def renewal_window(self, cert_pem, renew_before_days=None):
        fallback = renew_at_default(cert_pem, renew_before_days)
        try:
            acme = self._client()
            if not _has(acme.directory, "renewalInfo"):
                return fallback, None, None, None
            t, next_check = acme.renewal_time(cert_pem)
        except Exception:
            return fallback, None, None, None
        if t is None:
            return fallback, None, None, None
        t = t if t.tzinfo else t.replace(tzinfo=_dt.timezone.utc)
        nc = next_check if next_check.tzinfo else next_check.astimezone(_dt.timezone.utc)
        # An operator's renew_before_days can only make renewal earlier, never later than ARI says.
        if renew_before_days:
            t = min(t, fallback)
        return t, t, None, nc
