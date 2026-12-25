"""Tests for MMIT v19.1.0-beta.1 Firewall & Network Security Suite (FWV84A-FWV84D)."""
from __future__ import annotations

import json
import pathlib

from app.p4 import (
    fw_enterprise_pppoe_rfc2516_bng_subscriber_isolation_fw_auditor as pppoe_mod,
    fw_enterprise_mpls_oam_lsp_ping_rfc8029_bfd_rfc5884_fw_auditor as oam_mod,
    fw_enterprise_vpls_bgp_rfc4761_mac_withdraw_storm_fw_auditor as vpls_mod,
    fw_enterprise_bgp_rtc_rfc4684_route_target_constraint_fw_auditor as rtc_mod,
)


def _assert_pass_and_fail(mod, name: str, cidr: str):
    ok = mod.evaluate_targets(None)
    assert ok["average_score"] == 100
    assert ok["overall_grade"] == "A"
    assert ok["overall_status"] == "PASS"
    assert ok["critical_findings"] == 0
    assert ok["high_findings"] == 0

    bad = mod.evaluate_targets([{"name": name, "platform": "test-lab", "cidr": cidr}])
    assert bad["average_score"] == 0
    assert bad["overall_grade"] == "F"
    assert bad["overall_status"] == "FAIL"
    assert bad["critical_findings"] == 2
    assert bad["high_findings"] == 2
    assert len(bad["rows"][0]["findings"]) == 5

    md = mod.render_markdown(bad)
    assert f"## Findings: {name}" in md
    assert "**[CRITICAL]**" in md


def test_pppoe_bng_subscriber_iso_auditor():
    _assert_pass_and_fail(pppoe_mod, "unthrottled-bng-01", "192.0.2.245/32")


def test_mpls_oam_lsp_ping_bfd_auditor():
    _assert_pass_and_fail(oam_mod, "exposed-oam-01", "198.51.100.246/32")


def test_vpls_bgp_mac_withdraw_auditor():
    _assert_pass_and_fail(vpls_mod, "uncapped-vsi-01", "203.0.113.247/32")


def test_bgp_rtc_route_target_constraint_auditor():
    _assert_pass_and_fail(rtc_mod, "wildcard-rtc-01", "192.0.2.248/32")


def test_openapi_registers_fwv84_endpoints():
    spec_file = pathlib.Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for slug in [
        "/api/v1/network/pppoe-bng-subscriber-iso-sec/audit",
        "/api/v1/network/mpls-oam-lsp-ping-bfd-sec/audit",
        "/api/v1/network/vpls-bgp-mac-withdraw-sec/audit",
        "/api/v1/network/bgp-rtc-route-target-constraint-sec/audit",
    ]:
        assert slug in paths, f"Missing OpenAPI path: {slug}"
        assert "post" in paths[slug]
