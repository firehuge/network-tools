"""Tests for Firewall v21.9 Suite (FWV109A-FWV109D): HTTP/2 Rapid-Reset CVE-2023-44487, DNS EDNS0 1232-Byte Cap, EFP-uRPF BCP 84 / RFC 8704, and Blast-RADIUS CVE-2024-3596."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.p4 import MODULES
from app.p4 import fw_enterprise_http2_rapid_reset_stream_flood_waf_fw_auditor as fwv109a
from app.p4 import fw_enterprise_dns_edns0_rfc6891_1232_mtu_frag_fw_auditor as fwv109b
from app.p4 import fw_enterprise_efp_urpf_bcp84_rfc8704_multihomed_sav_fw_auditor as fwv109c
from app.p4 import fw_enterprise_blast_radius_cve20243596_msg_auth_fw_auditor as fwv109d

SUITE = [
    (fwv109a, "http2-rapid-reset-stream-flood-sec", "http2_vips"),
    (fwv109b, "dns-edns0-rfc6891-1232-mtu-sec", "dns_resolvers"),
    (fwv109c, "efp-urpf-bcp84-rfc8704-sav-sec", "multihomed_edge_routers"),
    (fwv109d, "blast-radius-cve20243596-sec", "radius_clients_and_servers"),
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


def test_openapi_v1_contains_all_v2190_firewall_routes():
    spec_file = Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _, slug, _ in SUITE:
        route = f"/api/v1/network/{slug}/audit"
        assert route in paths, f"Missing OpenAPI route {route}"
        post_op = paths[route].get("post", {})
        assert "Firewall" in post_op.get("tags", [])
