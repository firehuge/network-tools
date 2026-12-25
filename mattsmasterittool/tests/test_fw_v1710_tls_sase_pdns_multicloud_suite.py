"""Tests for v17.1.0 Firewall & Network Suite (FWV71A-FWV71D)."""
from __future__ import annotations

import pytest

from app.p4 import (
    fw_enterprise_tls_13_ssl_decryption_ja4_hsm_keyless_edge_auditor as FWV71A,
    fw_enterprise_ztna_sase_swg_casb_dlp_remote_browser_rbi_auditor as FWV71B,
    fw_enterprise_dns_rpz_doh_dot_tunneling_dga_protective_dns_auditor as FWV71C,
    fw_enterprise_cloud_transit_gateway_aws_azure_gcp_interconnect_fw_auditor as FWV71D,
)

CASES = [
    (FWV71A, "/api/v1/network/tls13-ssl-inspect-ja4-hsm-sec/audit", "/network/tls13-ssl-inspect-ja4-hsm-sec/report.md"),
    (FWV71B, "/api/v1/network/sase-sse-ztna-swg-casb-rbi-sec/audit", "/network/sase-sse-ztna-swg-casb-rbi-sec/report.md"),
    (FWV71C, "/api/v1/network/pdns-rpz-tunneling-dga-egress-sec/audit", "/network/pdns-rpz-tunneling-dga-egress-sec/report.md"),
    (FWV71D, "/api/v1/network/multicloud-transit-gwlb-vwan-ngfw-sec/audit", "/network/multicloud-transit-gwlb-vwan-ngfw-sec/report.md"),
]


@pytest.mark.parametrize("mod,api_path,md_path", CASES)
def test_v1710_fw_module_eval_and_routes(mod, api_path, md_path):
    res = mod.evaluate_posture()
    assert res["ok"] is True
    assert 0 <= res["score"] <= 100
    assert res["passed_checks"] + res["failed_checks"] == len(mod.CHECKS)

    all_pass = mod.evaluate_posture({
        "target": "verified-edge.example.net",
        "mgmt_ip": "192.0.2.110",
        "controls": {c[0]: True for c in mod.CHECKS},
    })
    assert all_pass["score"] == 100
    assert all_pass["grade"] == "A"
    assert all_pass["risk_level"] == "low"

    all_fail = mod.evaluate_posture({
        "target": "unhardened-edge.example.net",
        "mgmt_ip": "192.0.2.111",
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
