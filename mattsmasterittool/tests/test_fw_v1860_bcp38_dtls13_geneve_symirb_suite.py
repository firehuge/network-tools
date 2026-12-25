"""Tests for MMIT v18.6.0-beta.1 Firewall & Network Security Suite (FWV80A-FWV80D)."""
from __future__ import annotations

import json
import pathlib

from app.p4 import (
    fw_enterprise_bcp38_urpf_rfc3704_antispoof_fw_auditor as urpf_mod,
    fw_enterprise_webrtc_turn_tls_dtls13_rfc9147_fw_auditor as webrtc_mod,
    fw_enterprise_geneve_rfc8926_nsh_sfc_overlay_fw_auditor as geneve_mod,
    fw_enterprise_evpn_vxlan_symmetric_irb_rfc9135_fw_auditor as symirb_mod,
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


def test_bcp38_urpf_antispoof_auditor():
    _assert_pass_and_fail(urpf_mod, "spoofable-edge-01", "192.0.2.205/32")


def test_webrtc_turn_tls_dtls13_auditor():
    _assert_pass_and_fail(webrtc_mod, "open-turn-01", "198.51.100.206/32")


def test_geneve_nsh_sfc_overlay_auditor():
    _assert_pass_and_fail(geneve_mod, "exposed-geneve-01", "203.0.113.207/32")


def test_evpn_vxlan_symmetric_irb_auditor():
    _assert_pass_and_fail(symirb_mod, "leaked-vrf-01", "192.0.2.208/32")


def test_openapi_registers_fwv80_endpoints():
    spec_file = pathlib.Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for slug in [
        "/api/v1/network/bcp38-urpf-antispoof-sec/audit",
        "/api/v1/network/webrtc-turn-tls-dtls13-sec/audit",
        "/api/v1/network/geneve-nsh-sfc-overlay-sec/audit",
        "/api/v1/network/evpn-vxlan-symmetric-irb-sec/audit",
    ]:
        assert slug in paths, f"Missing OpenAPI path: {slug}"
        assert "post" in paths[slug]
