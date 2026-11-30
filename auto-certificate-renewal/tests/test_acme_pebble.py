"""End-to-end ACME DNS-01 against Pebble (Let's Encrypt's test CA) + pebble-challtestsrv as DNS.
Runs when ACR_PEBBLE_DIR points at a folder with pebble, pebble-challtestsrv and certs/{cert,key}.pem
(scripts/get-pebble.sh downloads them). Skipped otherwise."""
import json
import os
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest

PD = os.environ.get("ACR_PEBBLE_DIR", "")
pytestmark = pytest.mark.skipif(not PD or not Path(PD, "pebble").exists(), reason="Pebble not available (set ACR_PEBBLE_DIR)")


def _wait(port, t=15):
    end = time.time() + t
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.5).close()
            return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError(f"port {port} did not open")


@pytest.fixture(scope="module")
def pebble(tmp_path_factory):
    d = tmp_path_factory.mktemp("pebble")
    conf = {"pebble": {"listenAddress": "127.0.0.1:14000", "managementListenAddress": "127.0.0.1:15000",
                       "certificate": f"{PD}/certs/cert.pem", "privateKey": f"{PD}/certs/key.pem", "httpPort": 5002, "tlsPort": 5001,
                       "ocspResponderURL": "", "externalAccountBindingRequired": False, "retryAfter": {"authz": 1, "order": 1},
                       "keyAlgorithm": "ecdsa",
                       "profiles": {"default": {"description": "default", "validityPeriod": 7776000},
                                    "shortlived": {"description": "short", "validityPeriod": 518400}}}}
    (d / "pebble.json").write_text(json.dumps(conf))
    env = {**os.environ, "PEBBLE_VA_NOSLEEP": "1", "PEBBLE_WFE_NONCEREJECT": "0", "PEBBLE_AUTHZREUSE": "0"}
    cts = subprocess.Popen([f"{PD}/pebble-challtestsrv", "-defaultIPv4", "127.0.0.1", "-defaultIPv6", "", "-http01", "", "-https01", "",
                            "-tlsalpn01", "", "-doh", "", "-dnsserver", "127.0.0.1:8053", "-management", "127.0.0.1:8055"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    peb = subprocess.Popen([f"{PD}/pebble", "-config", str(d / "pebble.json"), "-dnsserver", "127.0.0.1:8053", "-strict"],
                           stdout=open(d / "pebble.log", "w"), stderr=subprocess.STDOUT, env=env)
    try:
        _wait(8055)
        _wait(14000)
        yield {"directory": "https://127.0.0.1:14000/dir", "ca_bundle": f"{PD}/certs/minica.pem", "log": d / "pebble.log"}
    finally:
        peb.terminate()
        cts.terminate()


def test_issue_with_dns01_profile_and_ari(svc, pebble):
    svc.add_issuer("pebble", "acme", {"directory": pebble["directory"], "ca_bundle": pebble["ca_bundle"], "dns": "challtestsrv",
                                      "dns_settings": {"url": "http://127.0.0.1:8055"}, "email": "acr-test@example.com"})
    info = svc.issuer_obj(1).check()
    assert info["ari"] is True and "shortlived" in info["profiles"]
    svc.add_cert("web", "pebble", "web.acr.test", ["web.acr.test", "*.acr.test"], key_type="ec256", profile="shortlived")
    vid = svc.issue("web")
    assert vid, svc.db.q("SELECT * FROM runs ORDER BY id DESC LIMIT 1", one=True)
    v = svc.latest_version(1)
    from app import certs
    ci = certs.info(v["cert_pem"])
    assert set(ci.sans) == {"web.acr.test", "*.acr.test"} and ci.lifetime_days < 7          # profile honoured
    assert v["chain_pem"].count("BEGIN CERTIFICATE") >= 1
    assert v["ari_start"], "ARI window expected from Pebble"
    steps = json.loads(svc.db.q("SELECT steps FROM runs WHERE kind='issue'", one=True)["steps"])
    assert any("dns-01" in s for s in steps)
    # account is reused on the second order
    svc.add_cert("rsa", "pebble", "rsa.acr.test", key_type="rsa3072")
    assert svc.issue("rsa")
    assert len(svc.db.q("SELECT * FROM issuers")) == 1
