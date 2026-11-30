"""DNS-01 providers. Each sets and removes _acme-challenge TXT records and can wait until they are live."""


def build(kind: str, settings: dict, secret: dict | None, cfg):
    if kind == "route53":
        from .route53 import Route53
        return Route53(settings, secret or {}, cfg)
    if kind == "challtestsrv":
        from .challtestsrv import ChallTestSrv
        return ChallTestSrv(settings)
    raise ValueError(f"unknown DNS provider {kind}")
