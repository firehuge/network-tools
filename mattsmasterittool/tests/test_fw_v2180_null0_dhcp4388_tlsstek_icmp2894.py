"""Tests for Firewall v21.8 Suite (FWV108A-FWV108D): Static Null0/Floating-AD, DHCP Lease-Query RFC 4388/5007, TLS STEK Rotation RFC 5077/8446, and ICMPv6 Renumbering RFC 2894 / NIQ RFC 4620."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.p4 import MODULES
from app.p4 import fw_enterprise_static_null0_sinkhole_floating_ad_fw_auditor as fwv108a
from app.p4 import fw_enterprise_dhcp_leasequery_rfc4388_5007_nak_fw_auditor as fwv108b
from app.p4 import fw_enterprise_tls_session_ticket_stek_rfc5077_pfs_fw_auditor as fwv108c
from app.p4 import fw_enterprise_icmpv6_renumbering_rfc2894_niq_rfc4620_fw_auditor as fwv108d

SUITE = [
    (fwv108a, "static-null0-sinkhole-floating-ad-sec", "core_routers"),
    (fwv108b, "dhcp-leasequery-rfc4388-5007-sec", "ddi_dhcp_servers"),
    (fwv108c, "tls-session-ticket-stek-rfc5077-sec", "tls_proxies"),
    (fwv108d, "icmpv6-renumbering-rfc2894-niq-sec", "ipv6_firewalls"),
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


def test_openapi_v1_contains_all_v2180_firewall_routes():
    spec_file = Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _, slug, _ in SUITE:
        route = f"/api/v1/network/{slug}/audit"
        assert route in paths, f"Missing OpenAPI route {route}"
        post_op = paths[route].get("post", {})
        assert "Firewall" in post_op.get("tags", [])
