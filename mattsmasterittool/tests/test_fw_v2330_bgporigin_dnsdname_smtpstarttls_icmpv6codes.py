"""Tests for Firewall v23.3 Suite (FWV123A-FWV123D): BGP ORIGIN Attribute RFC 4271 INCOMPLETE Leak, DNS DNAME RFC 6672 Subtree Loop & Synthesis Amplification, SMTP STARTTLS RFC 3207 Stripping & Downgrade, and ICMPv6 Type 1/Type 4 RFC 4443 Code-Filter Guard."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.p4 import MODULES
from app.p4 import fw_enterprise_bgp_origin_attr_rfc4271_incomplete_leak_fw_auditor as fwv123a
from app.p4 import fw_enterprise_dns_dname_rfc6672_subtree_loop_amp_fw_auditor as fwv123b
from app.p4 import fw_enterprise_smtp_starttls_rfc3207_stripping_downgrade_fw_auditor as fwv123c
from app.p4 import fw_enterprise_icmpv6_dest_unreach_param_problem_rfc4443_fw_auditor as fwv123d

SUITE = [
    (fwv123a, "bgp-origin-attr-rfc4271-sec", "bgp_edge_routers"),
    (fwv123b, "dns-dname-rfc6672-loop-sec", "dns_servers"),
    (fwv123c, "smtp-starttls-rfc3207-strip-sec", "mail_relays"),
    (fwv123d, "icmpv6-type1-type4-rfc4443-sec", "ipv6_perimeter_firewalls"),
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


def test_openapi_v1_contains_all_v2330_firewall_routes():
    spec_file = Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _, slug, _ in SUITE:
        route = f"/api/v1/network/{slug}/audit"
        assert route in paths, f"Missing OpenAPI route {route}"
        post_op = paths[route].get("post", {})
        assert "Firewall" in post_op.get("tags", [])
