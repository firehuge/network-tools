"""Unit tests for East-West Microsegmentation & Host Firewall Auditor."""
from __future__ import annotations

from app.p4.fw_microsegmentation_host_firewall_policy import (
    audit_microsegmentation_host_firewall,
    render_microseg_markdown,
)


def test_microseg_hardened_and_weak():
    hardened = """
    illumio ven-policy
    full-enforcement default-deny tier0-isolate
    label-policy app-env-role process-aware
    block-smb deny-winrm
    tamper-protect policy-drift-enforce
    syslog siem
    """
    res_good = audit_microsegmentation_host_firewall(hardened)
    assert res_good["score"] == 100
    assert res_good["microseg_hardened"] is True
    assert res_good["vendor_detected"] == "illumio_pce"

    weak = """
    enforcement-mode visibility
    east-west allow-any
    """
    res_bad = audit_microsegmentation_host_firewall(weak)
    assert res_bad["score"] < 40
    assert {"USEG-001", "USEG-002", "USEG-003"} <= {f["id"] for f in res_bad["findings"]}
    assert "USEG-001" in render_microseg_markdown(res_bad)
