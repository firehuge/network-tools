"""Tests for v16.6.0 Firewall & Network Suite (FWV67A-FWV67D)."""
from __future__ import annotations

import pytest

from app.p4 import (
    fw_enterprise_dhcp_snooping_dai_ipsg_option82_starvation_auditor as FWV67A,
    fw_enterprise_ntp_nts_rfc8915_ptpv2_time_spoof_amplification_auditor as FWV67B,
    fw_enterprise_snmpv3_usm_aes256_netconf_gnmi_telemetry_mgmt_auditor as FWV67C,
    fw_enterprise_syslog_tls_rfc5425_netflow_ipfix_siem_integrity_auditor as FWV67D,
)

CASES = [
    (FWV67A, "/api/v1/network/l2-dhcp-snooping-dai-ipsg-sec/audit", "/network/l2-dhcp-snooping-dai-ipsg-sec/report.md"),
    (FWV67B, "/api/v1/network/time-sync-nts-ptpv2-spoof-sec/audit", "/network/time-sync-nts-ptpv2-spoof-sec/report.md"),
    (FWV67C, "/api/v1/network/mgmt-snmpv3-netconf-gnmi-mtls-sec/audit", "/network/mgmt-snmpv3-netconf-gnmi-mtls-sec/report.md"),
    (FWV67D, "/api/v1/network/syslog-tls-rfc5425-ipfix-siem-sec/audit", "/network/syslog-tls-rfc5425-ipfix-siem-sec/report.md"),
]


@pytest.mark.parametrize("mod,api_path,md_path", CASES)
def test_v1660_fw_module_eval_and_routes(mod, api_path, md_path):
    res = mod.evaluate_posture()
    assert res["ok"] is True
    assert 0 <= res["score"] <= 100
    assert res["passed_checks"] + res["failed_checks"] == len(mod.CHECKS)

    all_pass = mod.evaluate_posture({
        "target": "verified-oob.example.net",
        "mgmt_ip": "192.0.2.70",
        "controls": {c[0]: True for c in mod.CHECKS},
    })
    assert all_pass["score"] == 100
    assert all_pass["grade"] == "A"
    assert all_pass["risk_level"] == "low"

    all_fail = mod.evaluate_posture({
        "target": "unhardened-oob.example.net",
        "mgmt_ip": "192.0.2.71",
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
