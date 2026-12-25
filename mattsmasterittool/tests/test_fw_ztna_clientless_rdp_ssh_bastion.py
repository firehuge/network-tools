"""Unit tests for Clientless ZTNA & Privileged RDP/SSH Bastion Auditor."""
from __future__ import annotations

from app.p4.fw_ztna_clientless_rdp_ssh_bastion import (
    audit_ztna_clientless_rdp_ssh_bastion,
    render_ztna_bastion_markdown,
)


def test_ztna_bastion_hardened_and_weak():
    hardened = """
    teleport ssh bastion
    webauthn short-lived-cert
    session-record audit-replay
    disable-clipboard file-transfer deny
    idle-timeout 15m device-posture
    syslog siem
    """
    res_good = audit_ztna_clientless_rdp_ssh_bastion(hardened)
    assert res_good["score"] == 100
    assert res_good["ztna_bastion_hardened"] is True
    assert res_good["vendor_detected"] == "teleport_ssm"

    weak = """
    public-rdp enable
    bypass-auth
    """
    res_bad = audit_ztna_clientless_rdp_ssh_bastion(weak)
    assert res_bad["score"] < 40
    assert {"ZTNA-001", "ZTNA-002", "ZTNA-003"} <= {f["id"] for f in res_bad["findings"]}
    assert "ZTNA-001" in render_ztna_bastion_markdown(res_bad)
