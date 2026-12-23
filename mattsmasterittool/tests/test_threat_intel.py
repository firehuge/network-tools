"""Tests for opt-in Threat-Intel IP Reputation Enrichment (AbuseIPDB v2 & AlienVault OTX)."""
from __future__ import annotations

import os
import tempfile

import httpx
import pytest

_D = tempfile.mkdtemp(prefix="mmit-ti-")


def _boot():
    import app.db as _db
    os.makedirs(_D, exist_ok=True)
    _db.DB_PATH = os.path.join(_D, "ti.db")
    with _db.conn() as c:
        c.executescript(_db.SCHEMA)
    from app.p4 import threat_intel as TI
    with _db.conn() as c:
        c.executescript(TI.SCHEMA)
    return TI


def test_private_and_invalid_ips_refused():
    TI = _boot()
    for bad in ("10.0.0.1", "10.20.30.40", "172.16.0.5", "127.0.0.1", "169.254.169.254", "224.0.0.1", "::1", "not-an-ip"):
        with pytest.raises(ValueError):
            TI.validate_public_ip(bad)
    assert str(TI.validate_public_ip("1.1.1.1")) == "1.1.1.1"


def test_off_by_default_and_encrypted_key_and_cache():
    TI = _boot()
    # Off by default
    r0 = TI.check_ip(org_id=1, ip_str="1.1.1.1", provider="abuseipdb")
    assert r0["ok"] is False and "disabled" in r0["error"]

    # Save key encrypted at rest
    TI.save_provider(org_id=1, provider="abuseipdb", enabled=True, api_key="secret-test-key-xyz", who="tester")
    from app.db import q
    row = q("SELECT api_key_enc FROM threat_intel_providers WHERE org_id=1 AND provider='abuseipdb'")[0]
    assert row["api_key_enc"] and "secret-test-key-xyz" not in row["api_key_enc"]

    calls = {"n": 0}
    def handler(req: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        assert req.headers.get("Key") == "secret-test-key-xyz"
        return httpx.Response(200, json={"data": {
            "ipAddress": "1.1.1.1", "abuseConfidenceScore": 0, "totalReports": 2,
            "countryCode": "AU", "isp": "Cloudflare", "usageType": "Content Delivery Network",
            "isWhitelisted": True,
        }})

    tr = httpx.MockTransport(handler)
    r1 = TI.check_ip(org_id=1, ip_str="1.1.1.1", provider="abuseipdb", transport=tr)
    assert r1["ok"] is True and r1["cached"] is False and r1["item"]["risk_level"] == "clean"
    assert calls["n"] == 1

    # Second call served from 24h SQLite cache without hitting external API
    r2 = TI.check_ip(org_id=1, ip_str="1.1.1.1", provider="abuseipdb", transport=tr)
    assert r2["ok"] is True and r2["cached"] is True
    assert calls["n"] == 1

    # Tenant isolation: org 2 does not see org 1's cache
    assert TI.list_cache(org_id=1) and not TI.list_cache(org_id=2)


def test_otx_provider_parsing():
    TI = _boot()
    TI.save_provider(org_id=3, provider="otx", enabled=True, api_key="otx-key-123", who="tester")

    def handler(req: httpx.Request) -> httpx.Response:
        assert req.headers.get("X-OTX-API-KEY") == "otx-key-123"
        return httpx.Response(200, json={
            "indicator": "8.8.8.8", "country_code": "US", "asn": "AS15169 Google",
            "pulse_info": {"count": 4},
        })

    res = TI.check_ip(org_id=3, ip_str="8.8.8.8", provider="otx", transport=httpx.MockTransport(handler))
    assert res["ok"] is True
    assert res["item"]["reports_or_pulses"] == 4
    assert res["item"]["confidence_score"] == 60
    assert res["item"]["risk_level"] == "high"


def test_zero_key_shodan_and_greynoise():
    TI = _boot()

    TI.save_provider(org_id=1, provider="shodan_internetdb", enabled=True, api_key="", who="tester")
    TI.save_provider(org_id=1, provider="greynoise", enabled=True, api_key="", who="tester")

    def handler(req: httpx.Request) -> httpx.Response:
        if "internetdb.shodan.io" in str(req.url):
            return httpx.Response(200, json={"ip": "1.1.1.1", "ports": [53, 80, 443], "vulns": ["CVE-2024-0001"], "tags": ["cdn"], "hostnames": ["one.one.one.one"]})
        if "api.greynoise.io" in str(req.url):
            return httpx.Response(200, json={"ip": "1.1.1.1", "noise": True, "riot": False, "classification": "malicious", "name": "scanner"})
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    r_s = TI.check_ip(org_id=1, ip_str="1.1.1.1", provider="shodan_internetdb", transport=transport)
    assert r_s["ok"] and r_s["item"]["reports_or_pulses"] == 1 and r_s["item"]["risk_level"] == "low"

    r_g = TI.check_ip(org_id=1, ip_str="1.1.1.1", provider="greynoise", transport=transport)
    assert r_g["ok"] and r_g["item"]["risk_level"] == "high" and r_g["item"]["confidence_score"] == 85
