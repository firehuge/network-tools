"""Tests for Firewall v22.9 Suite (FWV119A-FWV119D): BGP Next-Hop Tracking & Fast-External-Fallover, DNS Special-Use RFC 6761/.internal/.home.arpa Query-Leak, SSH ForwardAgent & AllowTcpForwarding Pivot, and AAA TACACS+/RADIUS Break-Glass Fallback Guard."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.p4 import MODULES
from app.p4 import fw_enterprise_bgp_nexthop_tracking_fast_fallover_flap_fw_auditor as fwv119a
from app.p4 import fw_enterprise_dns_rfc6761_dot_internal_home_arpa_leak_fw_auditor as fwv119b
from app.p4 import fw_enterprise_ssh_agent_tcp_forwarding_socks_pivot_fw_auditor as fwv119c
from app.p4 import fw_enterprise_aaa_tacacs_radius_break_glass_fallback_fw_auditor as fwv119d

SUITE = [
    (fwv119a, "bgp-nht-fast-fallover-sec", "bgp_core_routers"),
    (fwv119b, "dns-rfc6761-internal-leak-sec", "enterprise_dns_boundaries"),
    (fwv119c, "ssh-agent-tcp-forward-pivot-sec", "ssh_mgmt_planes"),
    (fwv119d, "aaa-tacacs-break-glass-fallback-sec", "aaa_managed_firewalls"),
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


def test_openapi_v1_contains_all_v2290_firewall_routes():
    spec_file = Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _, slug, _ in SUITE:
        route = f"/api/v1/network/{slug}/audit"
        assert route in paths, f"Missing OpenAPI route {route}"
        post_op = paths[route].get("post", {})
        assert "Firewall" in post_op.get("tags", [])
