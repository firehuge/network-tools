"""Tests for Firewall v23.1 Suite (FWV121A-FWV121D): TCP USER_TIMEOUT RFC 5482 & FIN-WAIT State-Leak, ICMPv4 Source-Quench RFC 6633 & Timestamp/Mask Info-Leak, DNS Lame-Delegation & Zone-Apex CNAME Hijack, and BGP soft-reconfiguration inbound Memory-Exhaustion Guard."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.p4 import MODULES
from app.p4 import fw_enterprise_tcp_user_timeout_rfc5482_finwait_state_leak_fw_auditor as fwv121a
from app.p4 import fw_enterprise_icmp_source_quench_rfc6633_timestamp_mask_fw_auditor as fwv121b
from app.p4 import fw_enterprise_dns_lame_delegation_apex_cname_hijack_fw_auditor as fwv121c
from app.p4 import fw_enterprise_bgp_soft_reconfig_inbound_adj_rib_mem_fw_auditor as fwv121d

SUITE = [
    (fwv121a, "tcp-rfc5482-finwait-state-sec", "stateful_firewalls"),
    (fwv121b, "icmp-rfc6633-timestamp-drop-sec", "perimeter_firewalls"),
    (fwv121c, "dns-lame-delegation-hijack-sec", "authoritative_dns_zones"),
    (fwv121d, "bgp-soft-reconfig-rib-mem-sec", "bgp_border_routers"),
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


def test_openapi_v1_contains_all_v2310_firewall_routes():
    spec_file = Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _, slug, _ in SUITE:
        route = f"/api/v1/network/{slug}/audit"
        assert route in paths, f"Missing OpenAPI route {route}"
        post_op = paths[route].get("post", {})
        assert "Firewall" in post_op.get("tags", [])
