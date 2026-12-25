"""Tests for Firewall v2090 suite (FWV101A-FWV101D): L2 Storm-Control/802.3x Pause, TCP Fast-Open, BGP MED, and RFC 6890 Bogon/Martian."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.p4 import MODULES
from app.p4 import fw_enterprise_l2_storm_control_8023x_pause_flood_fw_auditor as fwv101a
from app.p4 import fw_enterprise_tcp_fast_open_rfc7413_cookie_replay_fw_auditor as fwv101b
from app.p4 import fw_enterprise_bgp_med_rfc4451_deterministic_oscillation_fw_auditor as fwv101c
from app.p4 import fw_enterprise_bogon_martian_rfc6890_full_bogon_filter_fw_auditor as fwv101d

SUITE = [
    (fwv101a, "l2-storm-control-8023x-pause-sec", "access_switches"),
    (fwv101b, "tcp-fast-open-rfc7413-cookie-sec", "tfo_gateways"),
    (fwv101c, "bgp-med-rfc4451-deterministic-sec", "bgp_borders"),
    (fwv101d, "bogon-martian-rfc6890-filter-sec", "edge_perimeters"),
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


def test_openapi_v1_contains_all_v2090_firewall_routes():
    spec_file = Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _, slug, _ in SUITE:
        route = f"/api/v1/network/{slug}/audit"
        assert route in paths, f"Missing OpenAPI route {route}"
        post_op = paths[route].get("post", {})
        assert "Firewall" in post_op.get("tags", [])
