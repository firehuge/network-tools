"""Tests for Firewall v21.3 Suite (FWV104A-FWV104D): BGP Large Communities RFC 8092, TCP MSS Clamping RFC 6691, NAT Port-Randomization RFC 6056 & ALG, and DNS Rebinding / NXDOMAIN."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.p4 import MODULES
from app.p4 import fw_enterprise_bgp_large_communities_rfc8092_strip_fw_auditor as fwv104a
from app.p4 import fw_enterprise_tcp_mss_clamping_overlay_mtu_rfc6691_fw_auditor as fwv104b
from app.p4 import fw_enterprise_nat_port_randomization_rfc6056_alg_fw_auditor as fwv104c
from app.p4 import fw_enterprise_dns_rebinding_rfc1918_nxdomain_guard_fw_auditor as fwv104d

SUITE = [
    (fwv104a, "bgp-large-communities-rfc8092-sec", "bgp_community_routers"),
    (fwv104b, "tcp-mss-clamping-rfc6691-sec", "tunnel_gateways"),
    (fwv104c, "nat-port-randomization-rfc6056-sec", "nat_gateways"),
    (fwv104d, "dns-rebinding-rfc1918-nxdomain-sec", "dns_firewalls"),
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


def test_openapi_v1_contains_all_v2130_firewall_routes():
    spec_file = Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _, slug, _ in SUITE:
        route = f"/api/v1/network/{slug}/audit"
        assert route in paths, f"Missing OpenAPI route {route}"
        post_op = paths[route].get("post", {})
        assert "Firewall" in post_op.get("tags", [])
