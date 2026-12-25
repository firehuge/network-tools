"""Tests for Firewall Landmark Milestone v22.0.0 Mega-Suite (FWV110A-FWV110D): SSH Terrapin CVE-2023-48795 Strict-KEX, BGP GSHUT RFC 8326, IPv6 RH0 RFC 5095 / Ext-Header RFC 9098, and TCP RFC 5961 Blind-Reset / Challenge-ACK."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.p4 import MODULES
from app.p4 import fw_enterprise_ssh_terrapin_cve202348795_strict_kex_mgmt_fw_auditor as fwv110a
from app.p4 import fw_enterprise_bgp_gshut_rfc8326_graceful_shutdown_drain_fw_auditor as fwv110b
from app.p4 import fw_enterprise_ipv6_rh0_rfc5095_ext_hdr_depth_rfc9098_fw_auditor as fwv110c
from app.p4 import fw_enterprise_tcp_rfc5961_blind_reset_challenge_ack_fw_auditor as fwv110d

SUITE = [
    (fwv110a, "ssh-terrapin-cve202348795-strict-kex-sec", "ssh_mgmt_devices"),
    (fwv110b, "bgp-gshut-rfc8326-drain-sec", "bgp_edge_routers"),
    (fwv110c, "ipv6-rh0-rfc5095-ext-hdr-rfc9098-sec", "ipv6_edge_firewalls"),
    (fwv110d, "tcp-rfc5961-blind-reset-ack-sec", "tcp_edge_devices"),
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


def test_openapi_v1_contains_all_v2200_firewall_routes():
    spec_file = Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _, slug, _ in SUITE:
        route = f"/api/v1/network/{slug}/audit"
        assert route in paths, f"Missing OpenAPI route {route}"
        post_op = paths[route].get("post", {})
        assert "Firewall" in post_op.get("tags", [])
