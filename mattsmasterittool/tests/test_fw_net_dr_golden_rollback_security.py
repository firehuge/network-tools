"""Unit tests for Network DR, Automated Commit-Rollback & Golden-Baseline Auditor."""
from __future__ import annotations

from app.p4.fw_net_dr_golden_rollback_security import (
    audit_net_dr_golden_rollback,
    render_net_dr_rollback_markdown,
)


def test_net_dr_golden_rollback_hardened_and_weak():
    hardened = """
    commit confirmed 10
    archival configuration transfer-on-commit scp://backup.example.com/configs
    sha256 drift-attestation golden-baseline
    dr-drill quarterly-restore
    log config syslog siem
    """
    res_good = audit_net_dr_golden_rollback(hardened)
    assert res_good["score"] == 100
    assert res_good["dr_rollback_ready"] is True
    assert res_good["vendor_detected"] == "juniper_junos"

    weak = """
    archive
     path tftp://192.0.2.99/backup.cfg
    """
    res_bad = audit_net_dr_golden_rollback(weak)
    assert res_bad["score"] < 40
    assert {"NDRB-001", "NDRB-002", "NDRB-003"} <= {f["id"] for f in res_bad["findings"]}
    assert "NDRB-001" in render_net_dr_rollback_markdown(res_bad)
