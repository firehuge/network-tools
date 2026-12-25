"""Tests for Firewall v22.2 Suite (FWV112A-FWV112D): BGP RFC 8950 Extended Next-Hop, WAN-MACsec GCM-AES-XPN-256 & MKA, BGP Dynamic-Neighbor Listen-Range Spoof, and Anycast VIP BGP RHI Health-Check Flap."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.p4 import MODULES
from app.p4 import fw_enterprise_bgp_rfc8950_ext_nexthop_v4_over_v6_fw_auditor as fwv112a
from app.p4 import fw_enterprise_wan_macsec_gcm_aes_xpn_256_mka_fw_auditor as fwv112b
from app.p4 import fw_enterprise_bgp_dynamic_neighbor_listen_range_spoof_fw_auditor as fwv112c
from app.p4 import fw_enterprise_anycast_vip_bgp_rhi_health_flap_fw_auditor as fwv112d

SUITE = [
    (fwv112a, "bgp-rfc8950-ext-nexthop-sec", "bgp_dualstack_routers"),
    (fwv112b, "wan-macsec-xpn-256-mka-sec", "wan_macsec_links"),
    (fwv112c, "bgp-dynamic-neighbor-listen-sec", "bgp_route_reflectors"),
    (fwv112d, "anycast-vip-bgp-rhi-sec", "anycast_adc_clusters"),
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


def test_openapi_v1_contains_all_v2220_firewall_routes():
    spec_file = Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _, slug, _ in SUITE:
        route = f"/api/v1/network/{slug}/audit"
        assert route in paths, f"Missing OpenAPI route {route}"
        post_op = paths[route].get("post", {})
        assert "Firewall" in post_op.get("tags", [])
