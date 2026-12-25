"""Tests for v16.3.0 Firewall & Network Suite (FWV65A-FWV65D)."""
from __future__ import annotations

import pytest

from app.p4 import (
    fw_enterprise_multicast_igmpv3_mldv2_pim_ssm_rp_flood_auditor as FWV65A,
    fw_enterprise_l2_discovery_lldp_cdp_edp_info_leak_guard_auditor as FWV65B,
    fw_enterprise_ipv6_dhcpv6_guard_ra_guard_send_ndp_exhaustion_auditor as FWV65C,
    fw_enterprise_sctp_diameter_gtp_5g_roaming_telecom_signaling_fw_auditor as FWV65D,
)

CASES = [
    (FWV65A, "/api/v1/network/multicast-igmpv3-pim-ssm-rp-sec/audit", "/network/multicast-igmpv3-pim-ssm-rp-sec/report.md"),
    (FWV65B, "/api/v1/network/l2-discovery-lldp-cdp-leak-guard-sec/audit", "/network/l2-discovery-lldp-cdp-leak-guard-sec/report.md"),
    (FWV65C, "/api/v1/network/ipv6-raguard-dhcpv6-ndp-exhaustion-sec/audit", "/network/ipv6-raguard-dhcpv6-ndp-exhaustion-sec/report.md"),
    (FWV65D, "/api/v1/network/telecom-sctp-diameter-gtp-sepp-fw-sec/audit", "/network/telecom-sctp-diameter-gtp-sepp-fw-sec/report.md"),
]


@pytest.mark.parametrize("mod,api_path,md_path", CASES)
def test_v1630_fw_module_eval_and_routes(mod, api_path, md_path):
    res = mod.evaluate_posture()
    assert res["ok"] is True
    assert 0 <= res["score"] <= 100
    assert res["passed_checks"] + res["failed_checks"] == len(mod.CHECKS)

    all_pass = mod.evaluate_posture({
        "target": "verified-core.example.net",
        "mgmt_ip": "192.0.2.50",
        "controls": {c[0]: True for c in mod.CHECKS},
    })
    assert all_pass["score"] == 100
    assert all_pass["grade"] == "A"
    assert all_pass["risk_level"] == "low"

    all_fail = mod.evaluate_posture({
        "target": "unhardened-edge.example.net",
        "mgmt_ip": "192.0.2.51",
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
