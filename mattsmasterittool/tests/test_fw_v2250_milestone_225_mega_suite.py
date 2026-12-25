"""Tests for Firewall Landmark Milestone v22.5.0 Mega-Suite (FWV115A-FWV115D): BGP max-med on-startup & IGP-BGP Sync RFC 5443, IPsec DF-Bit RFC 4301 / ECN RFC 6040, Stateful Firewall Timeouts RFC 5382/7857, and Reverse-Proxy XFF RFC 7239 IP-Spoofing Guard."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.p4 import MODULES
from app.p4 import fw_enterprise_bgp_max_med_on_startup_igp_sync_rfc5443_fw_auditor as fwv115a
from app.p4 import fw_enterprise_ipsec_df_bit_rfc4301_outer_ecn_frag_fw_auditor as fwv115b
from app.p4 import fw_enterprise_tcp_stateful_fw_timeout_rfc5382_rfc7857_auditor as fwv115c
from app.p4 import fw_enterprise_http_xff_rfc7239_trusted_proxy_spoof_waf_auditor as fwv115d

SUITE = [
    (fwv115a, "bgp-max-med-igp-sync-rfc5443-sec", "bgp_igp_routers"),
    (fwv115b, "ipsec-df-bit-rfc4301-ecn-sec", "ipsec_tunnels"),
    (fwv115c, "tcp-stateful-timeout-rfc5382-sec", "stateful_firewalls"),
    (fwv115d, "http-xff-rfc7239-proxy-spoof-sec", "reverse_proxies"),
]


def test_modules_registered_and_servicenow_last():
    assert MODULES[-1] == "servicenow"
    for mod, _, _ in SUITE:
        assert mod.__name__.split(".")[-1] in MODULES


@pytest.mark.parametrize("mod,slug,list_key", SUITE)
def test_default_compliant_posture(mod, slug, list_key):
    res = mod.evaluate_posture({})
    assert res["status"] == "ok"
    assert res["audited_count"] == 1
    assert res["passing_count"] == 1
    assert res["failing_count"] == 0
    assert res["average_score"] == 100.0
    assert res["findings"][0]["compliant"] is True
    assert res["findings"][0]["failed_controls"] == []


@pytest.mark.parametrize("mod,slug,list_key", SUITE)
def test_non_compliant_posture_flags_all_failed_controls(mod, slug, list_key):
    res = mod.evaluate_posture({list_key: [{"name": "edge-fail-01"}]})
    assert res["status"] == "ok"
    assert res["audited_count"] == 1
    assert res["passing_count"] == 0
    assert res["failing_count"] == 1
    assert res["average_score"] == 0.0
    assert res["findings"][0]["compliant"] is False
    assert len(res["findings"][0]["failed_controls"]) == 5


def test_openapi_v1_contains_all_v2250_firewall_routes():
    spec_file = Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _, slug, _ in SUITE:
        route = f"/api/v1/network/{slug}/audit"
        assert route in paths, f"Missing OpenAPI route {route}"
        post_op = paths[route].get("post", {})
        assert "Firewall" in post_op.get("tags", [])
