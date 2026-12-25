"""Tests for Firewall v21.6 Suite (FWV106A-FWV106D): IP Directed-Broadcast RFC 2644, BGP TCP-AO RFC 5925 Keychain, L2 MAC-Move/Flap Errdisable, and GRE Key RFC 2890 / Keepalive."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.p4 import MODULES
from app.p4 import fw_enterprise_ip_directed_broadcast_rfc2644_smurf_fw_auditor as fwv106a
from app.p4 import fw_enterprise_bgp_tcp_ao_rfc5925_keychain_rotation_fw_auditor as fwv106b
from app.p4 import fw_enterprise_l2_mac_move_flap_errdisable_recovery_fw_auditor as fwv106c
from app.p4 import fw_enterprise_gre_keepalive_key_rfc2890_spoof_fw_auditor as fwv106d

SUITE = [
    (fwv106a, "ip-directed-broadcast-rfc2644-sec", "l3_gateways"),
    (fwv106b, "bgp-tcp-ao-rfc5925-keychain-sec", "bgp_auth_peers"),
    (fwv106c, "l2-mac-move-flap-errdisable-sec", "l2_switches"),
    (fwv106d, "gre-keepalive-key-rfc2890-sec", "gre_gateways"),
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


def test_openapi_v1_contains_all_v2160_firewall_routes():
    spec_file = Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _, slug, _ in SUITE:
        route = f"/api/v1/network/{slug}/audit"
        assert route in paths, f"Missing OpenAPI route {route}"
        post_op = paths[route].get("post", {})
        assert "Firewall" in post_op.get("tags", [])
