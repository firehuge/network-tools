"""Tests for Firewall v22.7 Suite (FWV117A-FWV117D): NTP monlist/KoD RFC 5905 Amplification, DNS RRL & ANY RFC 8482 Amplification, DNS QNAME Minimization RFC 9156 / NSEC RFC 8198, and IPv6 RFC 8981 Privacy vs. RFC 7217 Stable-Opaque Attribution Guard."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.p4 import MODULES
from app.p4 import fw_enterprise_ntp_rfc5905_monlist_kod_amplification_fw_auditor as fwv117a
from app.p4 import fw_enterprise_dns_rrl_rfc8482_any_query_amplification_fw_auditor as fwv117b
from app.p4 import fw_enterprise_dns_qname_minimization_rfc9156_nsec8198_fw_auditor as fwv117c
from app.p4 import fw_enterprise_ipv6_rfc8981_privacy_rfc7217_stable_opaque_fw_auditor as fwv117d

SUITE = [
    (fwv117a, "ntp-rfc5905-monlist-kod-sec", "ntp_edge_nodes"),
    (fwv117b, "dns-rrl-rfc8482-any-sec", "authoritative_dns_edges"),
    (fwv117c, "dns-qname-min-rfc9156-sec", "recursive_resolvers"),
    (fwv117d, "ipv6-rfc8981-rfc7217-attr-sec", "ipv6_access_zones"),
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


def test_openapi_v1_contains_all_v2270_firewall_routes():
    spec_file = Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _, slug, _ in SUITE:
        route = f"/api/v1/network/{slug}/audit"
        assert route in paths, f"Missing OpenAPI route {route}"
        post_op = paths[route].get("post", {})
        assert "Firewall" in post_op.get("tags", [])
