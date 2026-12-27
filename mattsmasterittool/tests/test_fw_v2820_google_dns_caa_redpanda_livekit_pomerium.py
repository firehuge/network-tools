"""Tests for MMIT Firewall v2820 suite (FWV169A-FWV169D)."""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_live_google_dns_caa_tlsa_perimeter_auditor as fw169a,
    fw_enterprise_redpanda_9644_pulsar_6650_bookkeeper_fw_auditor as fw169b,
    fw_enterprise_livekit_7880_mediasoup_coturn_3478_webrtc_fw_auditor as fw169c,
    fw_enterprise_pomerium_oauth2proxy_authelia_iap_fw_auditor as fw169d,
)


def _client_for(mod) -> TestClient:
    app = FastAPI()
    mod.register(app)
    return TestClient(app)


def test_fw169a_offline_and_ui_and_markdown():
    rep = fw169a.evaluate_live_google_dns_caa_tlsa({})
    assert rep["summary"]["total_domains"] == 3
    assert rep["rows"][0]["severity"] == "PASS"
    assert rep["rows"][2]["severity"] == "CRITICAL"

    client = _client_for(fw169a)
    r_ui = client.get(fw169a.ROUTE_BASE)
    assert r_ui.status_code == 200
    assert 'scope="col"' in r_ui.text
    r_md = client.get(f"{fw169a.ROUTE_BASE}/report.md")
    assert r_md.status_code == 200
    assert "# Live Google Public DNS DoH CAA" in r_md.text


def test_fw169a_live_google_dns_doh_caa_lookup():
    for dom in ("cloudflare.com", "google.com"):
        res = fw169a.query_live_google_dns_caa(dom)
        if res["status"] == 200:
            assert res["ok"] is True
            assert len(res["records"]) >= 1
    rep = fw169a.evaluate_live_google_dns_caa_tlsa({"live_lookup": True, "domains": [{"domain": "google.com"}]})
    assert rep["summary"]["total_domains"] == 1
    if rep["rows"][0]["live_http_status"] == 200:
        assert rep["rows"][0]["caa_count"] >= 1


def test_fw169b_redpanda_pulsar_bookkeeper():
    rep = fw169b.evaluate_redpanda_pulsar_bookkeeper_fw({})
    assert rep["summary"]["total_targets"] == 3
    assert rep["rows"][0]["severity"] == "PASS"
    assert rep["rows"][2]["severity"] == "CRITICAL"

    client = _client_for(fw169b)
    assert client.get(fw169b.ROUTE_BASE).status_code == 200
    assert client.get(f"{fw169b.ROUTE_BASE}/report.md").status_code == 200


def test_fw169c_livekit_mediasoup_coturn():
    rep = fw169c.evaluate_livekit_mediasoup_coturn_webrtc_fw({})
    assert rep["summary"]["total_targets"] == 3
    assert rep["rows"][0]["severity"] == "PASS"
    assert rep["rows"][2]["severity"] == "CRITICAL"

    client = _client_for(fw169c)
    assert client.get(fw169c.ROUTE_BASE).status_code == 200
    assert client.get(f"{fw169c.ROUTE_BASE}/report.md").status_code == 200


def test_fw169d_pomerium_oauth2proxy_authelia():
    rep = fw169d.evaluate_pomerium_oauth2proxy_authelia_iap_fw({})
    assert rep["summary"]["total_targets"] == 3
    assert rep["rows"][0]["severity"] == "PASS"
    assert rep["rows"][2]["severity"] == "CRITICAL"

    client = _client_for(fw169d)
    assert client.get(fw169d.ROUTE_BASE).status_code == 200
    assert client.get(f"{fw169d.ROUTE_BASE}/report.md").status_code == 200
