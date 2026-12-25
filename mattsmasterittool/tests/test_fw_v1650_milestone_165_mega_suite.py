"""Tests for Ed25519-Signed Milestone v16.5.0 Firewall Mega-Suite (FWV66A-FWV66D)."""
from __future__ import annotations

import pytest

from app.p4 import (
    fw_enterprise_anycast_dns_bgp_ecmp_health_blackhole_dr_auditor as FWV66A,
    fw_enterprise_quic_http3_masque_udp443_dpi_evasion_fw_auditor as FWV66B,
    fw_enterprise_zero_trust_microseg_illumio_guardicore_host_fw_auditor as FWV66C,
    fw_enterprise_wifi_8021x_radsec_eduroam_passpoint_hs20_auditor as FWV66D,
)

CASES = [
    (FWV66A, "/api/v1/network/anycast-dns-bgp-ecmp-dr-sec/audit", "/network/anycast-dns-bgp-ecmp-dr-sec/report.md"),
    (FWV66B, "/api/v1/network/quic-http3-masque-udp443-fw-sec/audit", "/network/quic-http3-masque-udp443-fw-sec/report.md"),
    (FWV66C, "/api/v1/network/zt-microseg-illumio-guardicore-hostfw-sec/audit", "/network/zt-microseg-illumio-guardicore-hostfw-sec/report.md"),
    (FWV66D, "/api/v1/network/wifi-8021x-radsec-passpoint-wips-sec/audit", "/network/wifi-8021x-radsec-passpoint-wips-sec/report.md"),
]


@pytest.mark.parametrize("mod,api_path,md_path", CASES)
def test_v1650_fw_milestone_module_eval_and_routes(mod, api_path, md_path):
    res = mod.evaluate_posture()
    assert res["ok"] is True
    assert 0 <= res["score"] <= 100
    assert res["passed_checks"] + res["failed_checks"] == len(mod.CHECKS)

    all_pass = mod.evaluate_posture({
        "target": "verified-edge.example.net",
        "mgmt_ip": "192.0.2.60",
        "controls": {c[0]: True for c in mod.CHECKS},
    })
    assert all_pass["score"] == 100
    assert all_pass["grade"] == "A"
    assert all_pass["risk_level"] == "low"

    all_fail = mod.evaluate_posture({
        "target": "unhardened-edge.example.net",
        "mgmt_ip": "192.0.2.61",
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
