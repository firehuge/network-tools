"""Tests for Firewall v2070 suite (FWV99A-FWV99D): BGP Add-Path/PIC, MPLS PHP/Explicit-Null, BGP ORF/Route-Refresh, and MT-ISIS."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.p4 import MODULES
from app.p4 import fw_enterprise_bgp_addpath_rfc7911_pic_path_id_fw_auditor as fwv99a
from app.p4 import fw_enterprise_mpls_php_explicit_null_rfc3032_exp_fw_auditor as fwv99b
from app.p4 import fw_enterprise_bgp_orf_rfc5291_route_refresh_dos_fw_auditor as fwv99c
from app.p4 import fw_enterprise_isis_mt_rfc5120_ipv4_ipv6_topology_parity_fw_auditor as fwv99d

SUITE = [
    (fwv99a, "bgp-addpath-rfc7911-pic-sec", "bgp_speakers"),
    (fwv99b, "mpls-php-explicit-null-rfc3032-sec", "mpls_edges"),
    (fwv99c, "bgp-orf-rfc5291-route-refresh-sec", "bgp_edges"),
    (fwv99d, "isis-mt-rfc5120-topology-parity-sec", "isis_routers"),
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


def test_openapi_v1_contains_all_v2070_firewall_routes():
    spec_file = Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _, slug, _ in SUITE:
        route = f"/api/v1/network/{slug}/audit"
        assert route in paths, f"Missing OpenAPI route {route}"
        post_op = paths[route].get("post", {})
        assert "Firewall" in post_op.get("tags", [])
