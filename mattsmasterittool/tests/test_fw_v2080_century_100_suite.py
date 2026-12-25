"""Tests for Firewall Century v2080 suite (FWV100A-FWV100D): BGP GR, Smart-Install/SZTP, IPv6 Flow-Label, and BGP-LS."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.p4 import MODULES
from app.p4 import fw_enterprise_bgp_gr_rfc4724_rfc8538_stale_path_fw_auditor as fwv100a
from app.p4 import fw_enterprise_smart_install_tcp4786_sztp_rfc8572_fw_auditor as fwv100b
from app.p4 import fw_enterprise_ipv6_flow_label_rfc6437_covert_scrub_fw_auditor as fwv100c
from app.p4 import fw_enterprise_bgp_ls_rfc9552_topology_export_leak_fw_auditor as fwv100d

SUITE = [
    (fwv100a, "bgp-gr-rfc4724-rfc8538-stale-sec", "bgp_gr_peers"),
    (fwv100b, "smart-install-tcp4786-sztp-rfc8572-sec", "bootstrap_devices"),
    (fwv100c, "ipv6-flow-label-rfc6437-scrub-sec", "ipv6_edges"),
    (fwv100d, "bgp-ls-rfc9552-topology-export-sec", "bgpls_speakers"),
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


def test_openapi_v1_contains_all_v2080_firewall_routes():
    spec_file = Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _, slug, _ in SUITE:
        route = f"/api/v1/network/{slug}/audit"
        assert route in paths, f"Missing OpenAPI route {route}"
        post_op = paths[route].get("post", {})
        assert "Firewall" in post_op.get("tags", [])
