"""Tests for Firewall v2050 Milestone Mega-Suite (FWV97A-FWV97D): CARP/pfsync, BGP RR/Confed/Private-ASN, ICMPv6 PMTUD/PTB, and OSPF NSSA/Stub."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.p4 import MODULES
from app.p4 import fw_enterprise_carp_pfsync_ha_state_sync_guard_fw_auditor as fwv97a
from app.p4 import fw_enterprise_bgp_rr_rfc4456_confederation_private_asn_fw_auditor as fwv97b
from app.p4 import fw_enterprise_icmpv6_pmtud_rfc8201_ptb_blackhole_fw_auditor as fwv97c
from app.p4 import fw_enterprise_ospf_nssa_rfc3101_stub_area_isolation_fw_auditor as fwv97d

SUITE = [
    (fwv97a, "carp-pfsync-ha-state-sync-sec", "ha_clusters"),
    (fwv97b, "bgp-rr-rfc4456-confederation-asn-sec", "bgp_reflectors"),
    (fwv97c, "icmpv6-pmtud-rfc8201-ptb-sec", "ipv6_gateways"),
    (fwv97d, "ospf-nssa-rfc3101-stub-area-sec", "ospf_abrs"),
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


def test_openapi_v1_contains_all_v2050_firewall_routes():
    spec_file = Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _, slug, _ in SUITE:
        route = f"/api/v1/network/{slug}/audit"
        assert route in paths, f"Missing OpenAPI route {route}"
        post_op = paths[route].get("post", {})
        assert "Firewall" in post_op.get("tags", [])
