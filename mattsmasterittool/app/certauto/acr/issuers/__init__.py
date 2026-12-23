from .base import Issued, Issuer, IssuerError, PendingIssue, renew_at_default  # noqa: F401


def build(kind: str, name: str, settings: dict, secret: dict | None, cfg, save_secret):
    """Build a vendored ACR CA issuer (ACME / Let's Encrypt or Microsoft AD CS)."""
    if kind == "acme":
        from .acme_issuer import AcmeIssuer
        return AcmeIssuer(name, settings, secret, cfg, save_secret)
    if kind == "adcs":
        from .adcs import AdcsIssuer
        return AdcsIssuer(name, settings, secret, cfg, save_secret)
    raise ValueError(f"unknown issuer kind {kind}")
