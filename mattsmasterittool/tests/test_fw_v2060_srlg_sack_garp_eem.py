"""Tests for Firewall v2060 suite (FWV98A-FWV98D): MPLS-TE SRLG/ERO, TCP SYN-Cookies/SACK-Panic, Proxy-ARP/GARP, and NetOps EEM/XML-API RBAC."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.p4 import MODULES
from app.p4 import fw_enterprise_mpls_te_srlg_ero_path_diversity_fw_auditor as fwv98a
from app.p4 import fw_enterprise_tcp_syn_cookie_rfc4987_sack_panic_fw_auditor as fwv98b
from app.p4 import fw_enterprise_proxy_arp_rfc1027_garp_poison_guard_fw_auditor as fwv98c
from app.p4 import fw_enterprise_netops_eem_event_script_xml_api_rbac_fw_auditor as fwv98d

SUITE = [
    (fwv98a, "mpls-te-srlg-ero-diversity-sec", "te_tunnels"),
    (fwv98b, "tcp-syn-cookie-rfc4987-sack-sec", "perimeter_stacks"),
    (fwv98c, "proxy-arp-rfc1027-garp-poison-sec", "routed_vlans"),
    (fwv98d, "netops-eem-event-script-rbac-sec", "netops_controllers"),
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


def test_openapi_v1_contains_all_v2060_firewall_routes():
    spec_file = Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _, slug, _ in SUITE:
        route = f"/api/v1/network/{slug}/audit"
        assert route in paths, f"Missing OpenAPI route {route}"
        post_op = paths[route].get("post", {})
        assert "Firewall" in post_op.get("tags", [])
