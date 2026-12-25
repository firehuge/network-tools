"""Unit tests for DHCP Snooping, IPAM, DAI & IPv6 RA-Guard Auditor."""
import pytest
from app.p4 import fw_dhcp_ipam_security as DHCP


def test_dhcp_ipam_hardened_and_disabled():
    good = DHCP.audit_dhcp_ipam_security(
        "ip dhcp snooping\n"
        "ip dhcp snooping vlan 10,20\n"
        "ip dhcp snooping trust\n"
        "ip dhcp snooping limit rate 15\n"
        "ip arp inspection vlan 10,20\n"
        "ip verify source\n"
        "ipv6 nd raguard attach-policy HOST\n"
        "ipv6 dhcp guard\n"
        "failover peer DHCP-HA\n"
        "ipam conflict-detection authoritative;\n"
        "logging host 203.0.113.50 syslog siem\n"
    )
    assert good["vendor"] == "cisco_iosxe"
    assert good["dhcp_ipam_score"] == 100
    assert good["dhcp_ipam_grade"] == "A"
    assert good["stig_dhcp_ready"] is True

    bad = DHCP.audit_dhcp_ipam_security("no ip dhcp snooping\n")
    assert bad["stig_dhcp_ready"] is False
    assert bad["dhcp_ipam_score"] == 0
    assert bad["dhcp_ipam_grade"] == "F"
    md = DHCP.render_dhcp_ipam_security_markdown(bad)
    assert "RFC 6105" in md
    assert "dhcp_snooping_trust_and_rate_limit" in md


def test_dhcp_ipam_empty_raises():
    with pytest.raises(ValueError):
        DHCP.audit_dhcp_ipam_security(" ")
