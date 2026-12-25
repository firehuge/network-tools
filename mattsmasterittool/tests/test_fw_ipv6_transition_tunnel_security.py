"""Unit tests for IPv6 Transition-Tunnel & Extension-Header Security Auditor."""
from __future__ import annotations

from app.p4.fw_ipv6_transition_tunnel_security import (
    audit_ipv6_transition_tunnel,
    render_ipv6_transition_markdown,
)


def test_ipv6_transition_tunnel_hardened_and_weak():
    hardened = """
    ipv6 access-list EDGE-IN
     deny 41 any any log
     deny udp any any eq 3544 log
     drop-ipv6-ext rh0-drop rfc7112
    ipv6 nd raguard policy ACCESS
    ipv6 dhcp guard policy ACCESS
    no ipv6 redirects
    icmpv6-rate-limit rfc4890
    syslog siem log-ipv6-drop
    """
    res_good = audit_ipv6_transition_tunnel(hardened)
    assert res_good["score"] == 100
    assert res_good["grade"] == "A"
    assert res_good["ipv6_transition_hardened"] is True
    assert res_good["vendor_detected"] == "cisco_iosxe"
    assert res_good["findings_count"] == 0

    weak = """
    ipv6 access-list OPEN
     permit 41 any any
     permit udp any any eq 3544
    """
    res_bad = audit_ipv6_transition_tunnel(weak)
    assert res_bad["score"] < 40
    assert res_bad["ipv6_transition_hardened"] is False
    ids = {f["id"] for f in res_bad["findings"]}
    assert {"V6TR-001", "V6TR-002", "V6TR-003", "V6TR-004"} <= ids

    md = render_ipv6_transition_markdown(res_bad)
    assert "IPv6 Transition-Mechanism Tunnel" in md
    assert "V6TR-001" in md
