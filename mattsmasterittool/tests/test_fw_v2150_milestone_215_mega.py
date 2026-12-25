"""Tests for Firewall Landmark Milestone 21.5.0-beta.1 Mega-Suite (FWV105A-FWV105D): ECMP Hash-Polarization, IPv6 ND Cache Exhaustion RFC 6583, BGP 4-Byte ASN RFC 6793, and BGP UCMP Link-Bandwidth."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.p4 import MODULES
from app.p4 import fw_enterprise_ecmp_hash_polarization_asymmetric_fw_auditor as fwv105a
from app.p4 import fw_enterprise_ipv6_nd_cache_exhaustion_rfc6583_fw_auditor as fwv105b
from app.p4 import fw_enterprise_bgp_4byte_asn_rfc6793_max_as_path_fw_auditor as fwv105c
from app.p4 import fw_enterprise_bgp_ucmp_link_bandwidth_rfc7911_fw_auditor as fwv105d

SUITE = [
    (fwv105a, "ecmp-hash-polarization-asymmetric-sec", "ecmp_fabrics"),
    (fwv105b, "ipv6-nd-cache-exhaustion-rfc6583-sec", "ipv6_gateways"),
    (fwv105c, "bgp-4byte-asn-rfc6793-max-as-sec", "bgp_asn_routers"),
    (fwv105d, "bgp-ucmp-link-bandwidth-sec", "ucmp_routers"),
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


def test_openapi_v1_contains_all_v2150_firewall_routes():
    spec_file = Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _, slug, _ in SUITE:
        route = f"/api/v1/network/{slug}/audit"
        assert route in paths, f"Missing OpenAPI route {route}"
        post_op = paths[route].get("post", {})
        assert "Firewall" in post_op.get("tags", [])
