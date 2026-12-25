"""Tests for Firewall v23.0 Landmark Mega-Suite (FWV120A-FWV120D): IKEv2 MOBIKE RFC 4555 Roaming Hijack, OSPF Stub Router RFC 6987 Max-Metric Graceful-Drain, IPv6 RA A/M/O Flags RFC 4861 SLAAC-vs-DHCPv6 Drift, and HTTP Reverse-Proxy Security-Header Perimeter Guard."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.p4 import MODULES
from app.p4 import fw_enterprise_ikev2_mobike_rfc4555_roaming_hijack_fw_auditor as fwv120a
from app.p4 import fw_enterprise_ospf_stub_router_rfc6987_max_metric_drain_fw_auditor as fwv120b
from app.p4 import fw_enterprise_ipv6_ra_amo_flags_rfc4861_slaac_dhcpv6_drift_fw_auditor as fwv120c
from app.p4 import fw_enterprise_http_reverse_proxy_sec_fetch_nosniff_headers_fw_auditor as fwv120d

SUITE = [
    (fwv120a, "ikev2-mobike-rfc4555-roaming-sec", "vpn_gateways"),
    (fwv120b, "ospf-stub-rfc6987-drain-sec", "ospf_core_routers"),
    (fwv120c, "ipv6-ra-amo-slaac-dhcpv6-sec", "ipv6_router_vlans"),
    (fwv120d, "http-proxy-sec-headers-sec", "reverse_proxy_vips"),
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


def test_openapi_v1_contains_all_v2300_firewall_routes():
    spec_file = Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _, slug, _ in SUITE:
        route = f"/api/v1/network/{slug}/audit"
        assert route in paths, f"Missing OpenAPI route {route}"
        post_op = paths[route].get("post", {})
        assert "Firewall" in post_op.get("tags", [])
