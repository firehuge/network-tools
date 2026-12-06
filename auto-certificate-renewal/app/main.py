"""Entry point: `python -m app.main` (the container runs this). HTTPS when ACR_TLS_CERT/KEY are set:
TLS 1.2+ only with SP 800-52r2 cipher suites. The web UI certificate can be replaced while running (Settings > Web
certificate, `acr web-cert`): see webcert.py for how the swap works without a restart."""
import os
import ssl

import uvicorn

from . import webcert
from .cryptopolicy import TLS12_CIPHERS
from .web import create_app

app = create_app()

if __name__ == "__main__":
    cert, key = os.environ.get("ACR_TLS_CERT") or None, os.environ.get("ACR_TLS_KEY") or None
    msg = webcert.startup_guard()  # a damaged certificate pair falls back to the previous one (.bak) instead of a server that cannot start
    if msg:
        print(msg)
    config = uvicorn.Config(app, host=os.environ.get("ACR_BIND", "0.0.0.0"), port=int(os.environ.get("ACR_PORT", "8443")),
                            ssl_certfile=cert, ssl_keyfile=key, ssl_ciphers=TLS12_CIPHERS,
                            proxy_headers=True, forwarded_allow_ips=os.environ.get("ACR_TRUSTED_PROXIES", "127.0.0.1"))
    config.load()
    if config.ssl:
        config.ssl.minimum_version = ssl.TLSVersion.TLSv1_2
        config.ssl.options |= ssl.OP_NO_COMPRESSION
        p = webcert.paths()
        if p and webcert.manage_status()["enabled"]:
            webcert.LIVE.attach(config.ssl, p)  # new certificates reach new connections without a restart
    uvicorn.Server(config).run()
