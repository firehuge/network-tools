"""Tests for v16.8.0 Firewall & Network Suite (FWV69A-FWV69D)."""
from __future__ import annotations

import pytest

from app.p4 import (
    fw_enterprise_macsec_8021ae_mka_gcm_aes_256_wan_dc_link_auditor as FWV69A,
    fw_enterprise_nac_8021x_mab_bypass_port_sec_ise_clearpass_auditor as FWV69B,
    fw_enterprise_stp_bpduguard_rootguard_udld_l2_loop_hijack_auditor as FWV69C,
    fw_enterprise_bgp_flowspec_rfc8955_rtbh_ddos_scrubbing_bgp_guard_auditor as FWV69D,
)

CASES = [
    (FWV69A, "/api/v1/network/macsec-8021ae-mka-gcm256-link-sec/audit", "/network/macsec-8021ae-mka-gcm256-link-sec/report.md"),
    (FWV69B, "/api/v1/network/nac-8021x-mab-closedmode-ise-sec/audit", "/network/nac-8021x-mab-closedmode-ise-sec/report.md"),
    (FWV69C, "/api/v1/network/l2-stp-bpduguard-rootguard-udld-sec/audit", "/network/l2-stp-bpduguard-rootguard-udld-sec/report.md"),
    (FWV69D, "/api/v1/network/ddos-bgp-flowspec-rfc8955-scrub-sec/audit", "/network/ddos-bgp-flowspec-rfc8955-scrub-sec/report.md"),
]


@pytest.mark.parametrize("mod,api_path,md_path", CASES)
def test_v1680_fw_module_eval_and_routes(mod, api_path, md_path):
    res = mod.evaluate_posture()
    assert res["ok"] is True
    assert 0 <= res["score"] <= 100
    assert res["passed_checks"] + res["failed_checks"] == len(mod.CHECKS)

    all_pass = mod.evaluate_posture({
        "target": "verified-l2.example.net",
        "mgmt_ip": "192.0.2.90",
        "controls": {c[0]: True for c in mod.CHECKS},
    })
    assert all_pass["score"] == 100
    assert all_pass["grade"] == "A"
    assert all_pass["risk_level"] == "low"

    all_fail = mod.evaluate_posture({
        "target": "unhardened-l2.example.net",
        "mgmt_ip": "192.0.2.91",
        "controls": {c[0]: False for c in mod.CHECKS},
    })
    assert all_fail["score"] == 0
    assert all_fail["grade"] == "F"
    assert all_fail["failed_checks"] == len(mod.CHECKS)

    md = mod.render_markdown(res)
    assert res["audit_title"] in md
    assert "| Control | Severity | Status | Remediation |" in md

    paths = {r.path for r in mod.router.routes}
    assert api_path in paths
    assert md_path in paths
