"""Tests for Firewall v22.6 Suite (FWV116A-FWV116D): DHCPv4 Failover MCLT / Kea HA, Multicast IGMPv3/MLDv2 Querier-Spoof, Egress SMTP Port-25 Botnet-Relay Blocking, and TLS 1.3 ECH RFC 9460 Decryption-Bypass Guard."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.p4 import MODULES
from app.p4 import fw_enterprise_dhcp_failover_rfc3074_mclt_kea_ha_fw_auditor as fwv116a
from app.p4 import fw_enterprise_igmpv3_rfc3376_mldv2_rfc3810_querier_spoof_fw_auditor as fwv116b
from app.p4 import fw_enterprise_egress_smtp_port25_spam_botnet_relay_fw_auditor as fwv116c
from app.p4 import fw_enterprise_tls13_ech_rfc9460_svcb_decryption_bypass_fw_auditor as fwv116d

SUITE = [
    (fwv116a, "dhcp-failover-mclt-kea-ha-sec", "dhcp_ha_clusters"),
    (fwv116b, "igmpv3-mldv2-querier-spoof-sec", "l2_multicast_vlans"),
    (fwv116c, "egress-smtp-port25-relay-sec", "egress_firewalls"),
    (fwv116d, "tls13-ech-rfc9460-bypass-sec", "tls_inspection_firewalls"),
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


def test_openapi_v1_contains_all_v2260_firewall_routes():
    spec_file = Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _, slug, _ in SUITE:
        route = f"/api/v1/network/{slug}/audit"
        assert route in paths, f"Missing OpenAPI route {route}"
        post_op = paths[route].get("post", {})
        assert "Firewall" in post_op.get("tags", [])
