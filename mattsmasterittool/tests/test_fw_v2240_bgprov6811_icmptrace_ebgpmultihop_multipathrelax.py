"""Tests for Firewall v22.4 Suite (FWV114A-FWV114D): BGP ROV RFC 6811/8481 Invalid-Drop Policy, ICMP RFC 1812 Traceroute Topology-Hiding, Multi-Hop eBGP Loopback-Binding, and BGP as-path multipath-relax ECMP Asymmetric-Return."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.p4 import MODULES
from app.p4 import fw_enterprise_bgp_rov_rfc6811_rfc8481_invalid_drop_policy_auditor as fwv114a
from app.p4 import fw_enterprise_icmp_rfc1812_traceroute_topology_hiding_fw_auditor as fwv114b
from app.p4 import fw_enterprise_ebgp_multihop_loopback_binding_spoof_fw_auditor as fwv114c
from app.p4 import fw_enterprise_bgp_multipath_relax_as_path_asymmetric_fw_auditor as fwv114d

SUITE = [
    (fwv114a, "bgp-rov-rfc6811-rfc8481-sec", "bgp_border_routers"),
    (fwv114b, "icmp-rfc1812-traceroute-hiding-sec", "perimeter_routers"),
    (fwv114c, "ebgp-multihop-loopback-sec", "multihop_ebgp_routers"),
    (fwv114d, "bgp-multipath-relax-ecmp-sec", "ecmp_bgp_firewalls"),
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


def test_openapi_v1_contains_all_v2240_firewall_routes():
    spec_file = Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _, slug, _ in SUITE:
        route = f"/api/v1/network/{slug}/audit"
        assert route in paths, f"Missing OpenAPI route {route}"
        post_op = paths[route].get("post", {})
        assert "Firewall" in post_op.get("tags", [])
