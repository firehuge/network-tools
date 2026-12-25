"""Tests for v17.2.0 Firewall & Network Suite (FWV72A-FWV72D)."""
from __future__ import annotations

import pytest

from app.p4 import (
    fw_enterprise_ics_ot_modbus_dnp3_opcua_deep_packet_firewall_auditor as FWV72A,
    fw_enterprise_iec62443_purdue_zone_conduit_safety_sis_isolation_auditor as FWV72B,
    fw_enterprise_edge_sdwan_branch_zero_touch_ztp_lte_starlink_failover_auditor as FWV72C,
    fw_enterprise_bgp_evpn_dc_interconnect_dci_stretched_vlan_storm_auditor as FWV72D,
)

CASES = [
    (FWV72A, "/api/v1/network/ics-modbus-dnp3-opcua-dpi-fw-sec/audit", "/network/ics-modbus-dnp3-opcua-dpi-fw-sec/report.md"),
    (FWV72B, "/api/v1/network/iec62443-purdue-sis-conduit-sec/audit", "/network/iec62443-purdue-sis-conduit-sec/report.md"),
    (FWV72C, "/api/v1/network/sdwan-branch-ztp-5g-leo-fw-sec/audit", "/network/sdwan-branch-ztp-5g-leo-fw-sec/report.md"),
    (FWV72D, "/api/v1/network/dci-stretched-l2-splitbrain-fw-sec/audit", "/network/dci-stretched-l2-splitbrain-fw-sec/report.md"),
]


@pytest.mark.parametrize("mod,api_path,md_path", CASES)
def test_v1720_fw_module_eval_and_routes(mod, api_path, md_path):
    res = mod.evaluate_posture()
    assert res["ok"] is True
    assert 0 <= res["score"] <= 100
    assert res["passed_checks"] + res["failed_checks"] == len(mod.CHECKS)

    all_pass = mod.evaluate_posture({
        "target": "verified-ot.example.net",
        "mgmt_ip": "192.0.2.120",
        "controls": {c[0]: True for c in mod.CHECKS},
    })
    assert all_pass["score"] == 100
    assert all_pass["grade"] == "A"
    assert all_pass["risk_level"] == "low"

    all_fail = mod.evaluate_posture({
        "target": "unhardened-ot.example.net",
        "mgmt_ip": "192.0.2.121",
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
