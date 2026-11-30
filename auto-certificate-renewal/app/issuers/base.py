import datetime as _dt
from dataclasses import dataclass, field

from ..certs import info


class IssuerError(Exception):
    pass


class PendingIssue(IssuerError):
    """The CA accepted the request but a person must approve it (AD CS 'pending'). Retry later."""

    def __init__(self, msg, request_id: str):
        super().__init__(msg)
        self.request_id = request_id


@dataclass
class Issued:
    cert_pem: bytes
    chain_pem: bytes
    notes: list[str] = field(default_factory=list)


def renew_at_default(cert_pem: bytes, renew_before_days: int | None = None) -> _dt.datetime:
    """When to renew without ARI: at 2/3 of the lifetime (Let's Encrypt guidance), or a fixed number
    of days before expiry if the operator set one (never later than 2/3 of the lifetime)."""
    ci = info(cert_pem)
    two_thirds = ci.not_before + (ci.not_after - ci.not_before) * 2 / 3
    if renew_before_days:
        return min(two_thirds, ci.not_after - _dt.timedelta(days=renew_before_days))
    return two_thirds


class Issuer:
    kind = "base"

    def __init__(self, name, settings, secret, cfg, save_secret):
        self.name, self.settings, self.secret, self.cfg, self._save = name, settings or {}, secret or {}, cfg, save_secret

    def issue(self, csr_pem: bytes, names: list[str], profile: str = "", log=print) -> Issued:
        raise NotImplementedError

    def renewal_window(self, cert_pem: bytes, renew_before_days: int | None = None):
        """Return (renew_at, ari_start, ari_end, next_check). Default: no ARI."""
        t = renew_at_default(cert_pem, renew_before_days)
        return t, None, None, None

    def check(self) -> dict:
        return {"ok": True}


def _revoke_unsupported(self, cert_pem: bytes, reason: str = "unspecified", log=print):
    raise IssuerError(f"{type(self).__name__} cannot revoke through ACR; revoke at the CA, then run `acr revoke ... --mark-only`")


Issuer.revoke = _revoke_unsupported
