"""Tests for Firewall v21.7 Suite (FWV107A-FWV107D): IKEv2 NAT-T/Fragmentation RFC 7383, BGP Next-Hop-Self/Third-Party, OSPF ABR LSA Filter/Max-LSA RFC 1765, and TCP Embryonic/Slowloris."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.p4 import MODULES
from app.p4 import fw_enterprise_ikev2_natt_rfc3948_frag_rfc7383_dpd_fw_auditor as fwv107a
from app.p4 import fw_enterprise_bgp_next_hop_self_third_party_hijack_fw_auditor as fwv107b
from app.p4 import fw_enterprise_ospf_abr_lsa_filter_max_lsa_rfc1765_fw_auditor as fwv107c
from app.p4 import fw_enterprise_tcp_embryonic_half_open_slowloris_fw_auditor as fwv107d

SUITE = [
    (fwv107a, "ikev2-natt-rfc3948-frag-rfc7383-sec", "ikev2_gateways"),
    (fwv107b, "bgp-next-hop-self-third-party-sec", "bgp_border_routers"),
    (fwv107c, "ospf-abr-lsa-filter-rfc1765-sec", "ospf_abr_routers"),
    (fwv107d, "tcp-embryonic-half-open-slowloris-sec", "perimeter_firewalls"),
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


def test_openapi_v1_contains_all_v2170_firewall_routes():
    spec_file = Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _, slug, _ in SUITE:
        route = f"/api/v1/network/{slug}/audit"
        assert route in paths, f"Missing OpenAPI route {route}"
        post_op = paths[route].get("post", {})
        assert "Firewall" in post_op.get("tags", [])
