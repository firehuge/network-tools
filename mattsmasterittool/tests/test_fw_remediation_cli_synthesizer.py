"""Unit tests for Multi-Vendor Firewall Remediation & Rollback CLI Synthesizer."""
from __future__ import annotations

from app.p4.fw_remediation_cli_synthesizer import (
    render_remediation_cli_markdown,
    synthesize_remediation_cli,
)


def test_remediation_cli_synthesizer_from_ids_and_config():
    res = synthesize_remediation_cli(
        finding_ids=["NDOS-001", "APPID-002", "PQCR-002", "SOAR-001"],
        target_vendor="paloalto_panos",
    )
    assert res["findings_mapped"] == 4
    assert res["requires_maintenance_window"] is True
    assert res["cab_risk_level"] == "high"
    assert "syn-cookies" in res["combined_apply_cli"]
    assert "rollback" in render_remediation_cli_markdown(res).lower()

    res_junos = synthesize_remediation_cli(
        finding_ids=["PQCR-002", "OOBM-001"],
        target_vendor="juniper_junos",
    )
    assert res_junos["findings_mapped"] == 2
    assert "commit confirmed 10" in res_junos["combined_apply_cli"]

    res_auto = synthesize_remediation_cli(config_text="telnet enable\nno-auth\n", target_vendor="fortinet_fortios")
    assert res_auto["findings_mapped"] >= 1
    assert res_auto["apply_commands_count"] >= 1
