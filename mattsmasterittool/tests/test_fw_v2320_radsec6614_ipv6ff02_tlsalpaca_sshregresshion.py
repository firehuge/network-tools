"""Tests for Firewall v23.2 Suite (FWV122A-FWV122D): RADIUS Shared-Secret & RadSec RFC 6614 TLS 1.3, IPv6 FF02::1 Multicast ICMPv6 Amplification Drop, TLS ALPN RFC 7301 ALPACA Cross-Protocol Guard, and SSH CVE-2024-6387 regreSSHion / MaxStartups Pre-Auth Guard."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.p4 import MODULES
from app.p4 import fw_enterprise_radius_shared_secret_radsec_rfc6614_tls13_fw_auditor as fwv122a
from app.p4 import fw_enterprise_ipv6_ff02_all_nodes_icmpv6_echo_amp_drop_fw_auditor as fwv122b
from app.p4 import fw_enterprise_tls_alpn_rfc7301_alpaca_cross_protocol_fw_auditor as fwv122c
from app.p4 import fw_enterprise_ssh_regresshion_cve2024_6387_maxstartups_fw_auditor as fwv122d

SUITE = [
    (fwv122a, "radius-secret-radsec-rfc6614-sec", "radius_clients"),
    (fwv122b, "ipv6-ff02-icmpv6-amp-drop-sec", "ipv6_edge_firewalls"),
    (fwv122c, "tls-alpn-rfc7301-alpaca-sec", "tls_edge_proxies"),
    (fwv122d, "ssh-regresshion-cve2024-6387-sec", "ssh_bastion_and_appliances"),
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


def test_openapi_v1_contains_all_v2320_firewall_routes():
    spec_file = Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _, slug, _ in SUITE:
        route = f"/api/v1/network/{slug}/audit"
        assert route in paths, f"Missing OpenAPI route {route}"
        post_op = paths[route].get("post", {})
        assert "Firewall" in post_op.get("tags", [])
