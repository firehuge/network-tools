"""Tests for MMIT v19.0.0-beta.1 Milestone Firewall Mega-Suite (FWV83A-FWV83D)."""
from __future__ import annotations

import json
import pathlib

from app.p4 import (
    fw_enterprise_uefi_httpboot_pxe_tftp_segment_fw_auditor as uefi_mod,
    fw_enterprise_capwap_rfc5415_wlc_dtls_tunnel_fw_auditor as capwap_mod,
    fw_enterprise_ipv6_teredo_6to4_isatap_transition_block_fw_auditor as ipv6blk_mod,
    fw_enterprise_est_rfc7030_acme_eab_device_enroll_fw_auditor as est_mod,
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


def test_uefi_httpboot_pxe_tftp_auditor():
    _assert_pass_and_fail(uefi_mod, "exposed-tftp-01", "192.0.2.235/32")


def test_capwap_wlc_dtls_tunnel_auditor():
    _assert_pass_and_fail(capwap_mod, "cleartext-wlc-01", "198.51.100.236/32")


def test_ipv6_teredo_6to4_isatap_block_auditor():
    _assert_pass_and_fail(ipv6blk_mod, "open-proto41-01", "203.0.113.237/32")


def test_est_acme_eab_device_enroll_auditor():
    _assert_pass_and_fail(est_mod, "legacy-scep-01", "192.0.2.238/32")


def test_openapi_registers_fwv83_endpoints():
    spec_file = pathlib.Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for slug in [
        "/api/v1/network/uefi-httpboot-pxe-tftp-sec/audit",
        "/api/v1/network/capwap-wlc-dtls-tunnel-sec/audit",
        "/api/v1/network/ipv6-teredo-6to4-isatap-block-sec/audit",
        "/api/v1/network/est-acme-eab-device-enroll-sec/audit",
    ]:
        assert slug in paths, f"Missing OpenAPI path: {slug}"
        assert "post" in paths[slug]
