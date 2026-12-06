"""DNS-01 providers. Each sets and removes _acme-challenge TXT records and can wait until they are live."""


def build(kind: str, settings: dict, secret: dict | None, cfg):
    if kind == "route53":
        from .route53 import Route53
        return Route53(settings, secret or {}, cfg)
    if kind == "challtestsrv":
        from .challtestsrv import ChallTestSrv
        return ChallTestSrv(settings)
    if kind == "cloudflare":
        from .cloudflare import Cloudflare
        return Cloudflare(settings, secret or {})
    if kind == "rfc2136":
        from .rfc2136 import RFC2136
        return RFC2136(settings, secret or {})
    if kind == "acme-dns":
        from .acmedns import AcmeDNS
        return AcmeDNS(settings, secret or {})
    raise ValueError(f"unknown DNS provider {kind}")
