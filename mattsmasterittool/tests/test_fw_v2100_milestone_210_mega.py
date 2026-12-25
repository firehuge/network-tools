"""Tests for Firewall Landmark Milestone 21.0.0-beta.1 Mega-Suite (FWV102A-FWV102D): DHCP Relay/IP-Helper, VRF-Lite Leak, IP Tiny-Frag/Overlap, and BGP allowas-in/as-override."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.p4 import MODULES
from app.p4 import fw_enterprise_dhcp_relay_ip_helper_rfc3046_opt82_fw_auditor as fwv102a
from app.p4 import fw_enterprise_vrf_lite_cross_vrf_route_leak_isolation_fw_auditor as fwv102b
from app.p4 import fw_enterprise_ip_tiny_frag_rfc1858_overlap_rfc6946_fw_auditor as fwv102c
from app.p4 import fw_enterprise_bgp_allowas_in_as_override_loop_guard_fw_auditor as fwv102d

SUITE = [
    (fwv102a, "dhcp-relay-ip-helper-rfc3046-sec", "dhcp_relays"),
    (fwv102b, "vrf-lite-cross-vrf-leak-sec", "vrf_routers"),
    (fwv102c, "ip-tiny-frag-rfc1858-overlap-sec", "frag_scrubbers"),
    (fwv102d, "bgp-allowas-in-as-override-sec", "mpls_ce_peers"),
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


def test_openapi_v1_contains_all_v2100_firewall_routes():
    spec_file = Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _, slug, _ in SUITE:
        route = f"/api/v1/network/{slug}/audit"
        assert route in paths, f"Missing OpenAPI route {route}"
        post_op = paths[route].get("post", {})
        assert "Firewall" in post_op.get("tags", [])
