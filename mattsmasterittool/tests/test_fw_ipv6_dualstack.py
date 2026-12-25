"""Unit tests for IPv6 & Dual-Stack Firewall Security Auditor (OMB M-21-07 / RFC 4890)."""
import pytest
from app.p4 import fw_ipv6_dualstack as V6


def test_ipv6_hardened_and_wide_open():
    good = V6.audit_ipv6_dualstack(
        "ipv6 access-list EDGE-V6-IN\n"
        " permit icmp any any packet-too-big\n"
        " permit icmp any any nd-ns\n"
        " deny 41 any any log\n"
        " deny ipv6 any any log\n"
        "ipv6 nd raguard policy ACCESS-PORTS\n"
        "ipv6 verify unicast source reachable-via rx\n"
    )
    assert good["vendor"] == "cisco"
    assert good["ipv6_score"] == 100
    assert good["ipv6_grade"] == "A"
    assert good["omb_m2107_ready"] is True

    bad = V6.audit_ipv6_dualstack(
        "ipv6 access-list WEAK-V6\n"
        " permit ipv6 any any\n"
        " permit icmp any any\n"
    )
    assert bad["vendor"] == "cisco"
    assert bad["omb_m2107_ready"] is False
    assert bad["ipv6_score"] == 0
    assert bad["ipv6_grade"] == "F"
    md = V6.render_ipv6_dualstack_markdown(bad)
    assert "OMB M-21-07" in md
    assert "no_unrestricted_ipv6_ingress" in md
    assert "ra_guard_and_dhcpv6_guard" in md


def test_ipv6_empty_raises():
    with pytest.raises(ValueError):
        V6.audit_ipv6_dualstack("   ")
