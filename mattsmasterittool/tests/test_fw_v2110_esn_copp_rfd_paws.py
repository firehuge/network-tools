"""Tests for Firewall v21.1 Suite (FWV103A-FWV103D): IPsec ESP ESN/Anti-Replay, CoPP ICMPv4/v6 Rate-Limit, BGP RFD RFC 7196, and TCP PAWS/Timestamps & ECN."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.p4 import MODULES
from app.p4 import fw_enterprise_ipsec_esp_esn_rfc4303_anti_replay_fw_auditor as fwv103a
from app.p4 import fw_enterprise_copp_icmp_rate_limit_rfc4443_fw_auditor as fwv103b
from app.p4 import fw_enterprise_bgp_route_flap_dampening_rfc7196_fw_auditor as fwv103c
from app.p4 import fw_enterprise_tcp_paws_timestamps_rfc7323_ecn_fw_auditor as fwv103d

SUITE = [
    (fwv103a, "ipsec-esp-esn-rfc4303-sec", "ipsec_tunnels"),
    (fwv103b, "copp-icmp-rate-limit-rfc4443-sec", "copp_routers"),
    (fwv103c, "bgp-route-flap-dampening-rfc7196-sec", "bgp_edge_routers"),
    (fwv103d, "tcp-paws-timestamps-rfc7323-sec", "tcp_scrubbers"),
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


def test_openapi_v1_contains_all_v2110_firewall_routes():
    spec_file = Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _, slug, _ in SUITE:
        route = f"/api/v1/network/{slug}/audit"
        assert route in paths, f"Missing OpenAPI route {route}"
        post_op = paths[route].get("post", {})
        assert "Firewall" in post_op.get("tags", [])
