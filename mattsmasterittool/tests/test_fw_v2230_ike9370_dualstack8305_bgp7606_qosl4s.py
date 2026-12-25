"""Tests for Firewall v22.3 Suite (FWV113A-FWV113D): IKEv2 RFC 9370 Hybrid ML-KEM PFS, IPv6 Happy-Eyeballs v2 RFC 8305 Dual-Stack Policy Parity, BGP RFC 7606 Treat-as-Withdraw Error-Handling, and QoS DSCP Trust-Boundary / L4S RFC 9330."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.p4 import MODULES
from app.p4 import fw_enterprise_ikev2_rfc9370_mlkem_hybrid_pfs_rekey_fw_auditor as fwv113a
from app.p4 import fw_enterprise_ipv6_rfc8305_dualstack_fw_policy_parity_auditor as fwv113b
from app.p4 import fw_enterprise_bgp_rfc7606_treat_as_withdraw_err_dos_fw_auditor as fwv113c
from app.p4 import fw_enterprise_qos_dscp_trust_boundary_l4s_rfc9330_fw_auditor as fwv113d

SUITE = [
    (fwv113a, "ikev2-rfc9370-mlkem-pfs-sec", "ipsec_vpn_gateways"),
    (fwv113b, "ipv6-rfc8305-dualstack-parity-sec", "dualstack_firewalls"),
    (fwv113c, "bgp-rfc7606-error-handling-sec", "bgp_edge_routers"),
    (fwv113d, "qos-dscp-trust-l4s-rfc9330-sec", "qos_edge_devices"),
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


def test_openapi_v1_contains_all_v2230_firewall_routes():
    spec_file = Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _, slug, _ in SUITE:
        route = f"/api/v1/network/{slug}/audit"
        assert route in paths, f"Missing OpenAPI route {route}"
        post_op = paths[route].get("post", {})
        assert "Firewall" in post_op.get("tags", [])
