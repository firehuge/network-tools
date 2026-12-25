"""Unit tests for OOB Console Server, BMC/IPMI & Bastion Network Security Auditor."""
import pytest
from app.p4 import fw_oob_bastion_console as OOB


def test_oob_bastion_console_hardened_and_exposed():
    good = OOB.audit_oob_bastion_console(
        "# Opengear OOB console server + BMC management VRF\n"
        "vrf definition OOB\n"
        "transport input ssh\n"
        "ssh version 2\n"
        "tacacs mfa fido2\n"
        "session-recording syslog siem\n"
        "exec-timeout 10 0\n"
        "bastion-only allow-list\n"
        "cellular-failover lte-failover\n"
    )
    assert good["vendor"] == "opengear"
    assert good["oob_security_score"] == 100
    assert good["oob_security_grade"] == "A"
    assert good["nist_ac17_oob_ready"] is True

    bad = OOB.audit_oob_bastion_console(
        "from untrust to idrac\ntransport input telnet\ncipher-suite 0\n"
    )
    assert bad["nist_ac17_oob_ready"] is False
    assert bad["oob_security_score"] == 0
    assert bad["oob_security_grade"] == "F"
    md = OOB.render_oob_bastion_console_markdown(bad)
    assert "NIST AC-17" in md
    assert "oob_vrf_and_bmc_vlan_isolation" in md


def test_oob_bastion_console_empty_raises():
    with pytest.raises(ValueError):
        OOB.audit_oob_bastion_console(" ")
