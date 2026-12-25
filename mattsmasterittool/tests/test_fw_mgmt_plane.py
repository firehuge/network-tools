"""Unit tests for Network Management-Plane, SNMPv3, NTP Auth & OOB Hardening Auditor."""
import pytest
from app.p4 import fw_mgmt_plane as M


def test_mgmt_plane_hardened_and_insecure():
    good = M.audit_mgmt_plane(
        "aaa new-model\n"
        "tacacs server ISE-01\n"
        "ip ssh version 2\n"
        "no ip http server\n"
        "line vty 0 4\n"
        " transport input ssh\n"
        " exec-timeout 10 0\n"
        "snmp-server group NETOPS v3 priv\n"
        "ntp authenticate\n"
        "ntp authentication-key 1 md5\n"
        "vrf definition Mgmt-intf\n"
    )
    assert good["vendor"] == "cisco"
    assert good["mgmt_score"] == 100
    assert good["mgmt_grade"] == "A"
    assert good["stig_mgmt_ready"] is True

    bad = M.audit_mgmt_plane(
        "line vty 0 4\n"
        " transport input telnet\n"
        "ip http server\n"
        "snmp-server community public RO\n"
    )
    assert bad["vendor"] == "cisco"
    assert bad["stig_mgmt_ready"] is False
    assert bad["mgmt_score"] == 0
    assert bad["mgmt_grade"] == "F"
    md = M.render_mgmt_plane_markdown(bad)
    assert "DISA STIG" in md
    assert "no_insecure_mgmt_protocols" in md
    assert "snmpv3_authpriv_only" in md


def test_mgmt_plane_empty_raises():
    with pytest.raises(ValueError):
        M.audit_mgmt_plane("  ")
