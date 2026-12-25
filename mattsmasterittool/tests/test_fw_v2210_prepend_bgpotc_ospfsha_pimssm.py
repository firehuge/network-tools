"""Tests for Firewall v22.1 Suite (FWV111A-FWV111D): BGP AS-Path Prepending Hygiene, BGP OTC RFC 9234 Route-Leak Prevention, OSPF SHA-256/512 RFC 5709 / RFC 7474, and Multicast PIM-SSM RFC 4607 / BSR-RP Spoof Guard."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.p4 import MODULES
from app.p4 import fw_enterprise_bgp_as_path_prepending_hygiene_cap_fw_auditor as fwv111a
from app.p4 import fw_enterprise_bgp_otc_rfc9234_route_leak_peerlock_fw_auditor as fwv111b
from app.p4 import fw_enterprise_ospf_sha256_rfc5709_rfc7474_crypto_auth_fw_auditor as fwv111c
from app.p4 import fw_enterprise_multicast_pim_ssm_rfc4607_bsr_rp_spoof_fw_auditor as fwv111d

SUITE = [
    (fwv111a, "bgp-as-path-prepending-hygiene-sec", "bgp_edge_routers"),
    (fwv111b, "bgp-otc-rfc9234-route-leak-sec", "bgp_peering_routers"),
    (fwv111c, "ospf-sha256-rfc5709-rfc7474-sec", "ospf_routers"),
    (fwv111d, "multicast-pim-ssm-rfc4607-rp-sec", "multicast_routers"),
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


def test_openapi_v1_contains_all_v2210_firewall_routes():
    spec_file = Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _, slug, _ in SUITE:
        route = f"/api/v1/network/{slug}/audit"
        assert route in paths, f"Missing OpenAPI route {route}"
        post_op = paths[route].get("post", {})
        assert "Firewall" in post_op.get("tags", [])
