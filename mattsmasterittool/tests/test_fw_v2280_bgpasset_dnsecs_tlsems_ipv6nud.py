"""Tests for Firewall v22.8 Suite (FWV118A-FWV118D): BGP AS_SET Deprecation RFC 9774/6472, DNS EDNS0 Client-Subnet ECS RFC 7871 Privacy, TLS 1.2 Extended Master Secret RFC 7627 / Secure Renegotiation RFC 5746, and IPv6 NUD RFC 7048 / RS Flood Neighbor-Cache Guard."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.p4 import MODULES
from app.p4 import fw_enterprise_bgp_as_set_rfc9774_rfc6472_deprecation_fw_auditor as fwv118a
from app.p4 import fw_enterprise_dns_edns0_client_subnet_ecs_rfc7871_privacy_fw_auditor as fwv118b
from app.p4 import fw_enterprise_tls_extended_master_secret_rfc7627_reneg_fw_auditor as fwv118c
from app.p4 import fw_enterprise_ipv6_nud_rfc7048_rs_flood_neighbor_cache_fw_auditor as fwv118d

SUITE = [
    (fwv118a, "bgp-as-set-rfc9774-sec", "bgp_edge_routers"),
    (fwv118b, "dns-ecs-rfc7871-privacy-sec", "enterprise_dns_resolvers"),
    (fwv118c, "tls-ems-rfc7627-reneg-sec", "tls_termination_vips"),
    (fwv118d, "ipv6-nud-rfc7048-rs-flood-sec", "ipv6_l3_gateways"),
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


def test_openapi_v1_contains_all_v2280_firewall_routes():
    spec_file = Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _, slug, _ in SUITE:
        route = f"/api/v1/network/{slug}/audit"
        assert route in paths, f"Missing OpenAPI route {route}"
        post_op = paths[route].get("post", {})
        assert "Firewall" in post_op.get("tags", [])
