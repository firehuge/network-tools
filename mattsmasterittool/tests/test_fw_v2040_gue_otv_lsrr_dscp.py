"""Tests for Firewall v2040 suite (FWV96A-FWV96D): GUE/FOU, OTV/FabricPath, LSRR/SSRR/ICMP-Redirect, and QoS DSCP/CS6/EF."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.p4 import MODULES
from app.p4 import fw_enterprise_gue_fou_rfc8086_udp_encap_bypass_fw_auditor as fwv96a
from app.p4 import fw_enterprise_otv_fabricpath_aed_control_plane_fw_auditor as fwv96b
from app.p4 import fw_enterprise_ip_lsrr_ssrr_icmp_redirect_drop_fw_auditor as fwv96c
from app.p4 import fw_enterprise_qos_dscp_cs6_ef_queue_starvation_fw_auditor as fwv96d

SUITE = [
    (fwv96a, "gue-fou-rfc8086-udp-encap-sec", "udp_tunnels"),
    (fwv96b, "otv-fabricpath-aed-control-plane-sec", "otv_edges"),
    (fwv96c, "ip-lsrr-ssrr-icmp-redirect-sec", "perimeter_firewalls"),
    (fwv96d, "qos-dscp-cs6-ef-starvation-sec", "qos_boundaries"),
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


def test_openapi_v1_contains_all_v2040_firewall_routes():
    spec_file = Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _, slug, _ in SUITE:
        route = f"/api/v1/network/{slug}/audit"
        assert route in paths, f"Missing OpenAPI route {route}"
        post_op = paths[route].get("post", {})
        assert "Firewall" in post_op.get("tags", [])
