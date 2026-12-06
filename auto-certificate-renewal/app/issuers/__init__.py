from .base import Issued, Issuer, IssuerError, PendingIssue, renew_at_default  # noqa: F401


def build(kind: str, name: str, settings: dict, secret: dict | None, cfg, save_secret):
    """save_secret(dict) persists issuer state (account key, CA key) encrypted."""
    if kind == "acme":
        from .acme_issuer import AcmeIssuer
        return AcmeIssuer(name, settings, secret, cfg, save_secret)
    if kind == "adcs":
        from .adcs import AdcsIssuer
        return AdcsIssuer(name, settings, secret, cfg, save_secret)
    if kind == "localca":
        from .localca import LocalCaIssuer
        return LocalCaIssuer(name, settings, secret, cfg, save_secret)
    if kind == "opensslca":
        from .opensslca import OpenSslCaIssuer
        return OpenSslCaIssuer(name, settings, secret, cfg, save_secret)
    from .inferred import INFERRED_ISSUERS
    if kind in INFERRED_ISSUERS:
        return INFERRED_ISSUERS[kind](name, settings, secret, cfg, save_secret)
    raise ValueError(f"unknown issuer kind {kind}")
