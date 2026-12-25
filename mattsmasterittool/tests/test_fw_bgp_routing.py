"""Unit tests for Multi-Vendor BGP & Routing Security Auditor."""
from app.p4 import fw_bgp_routing as B


def test_bgp_manrs_hardened_and_open():
    good = B.audit_bgp_routing(
        "router bgp 65001\n"
        " bgp rpki server tcp 192.0.2.10 port 3323 refresh 300\n"
        " neighbor 198.51.100.1 remote-as 65002\n"
        " neighbor 198.51.100.1 password 7 REDACTED\n"
        " neighbor 198.51.100.1 ttl-security hops 1\n"
        " neighbor 198.51.100.1 fall-over bfd\n"
        " neighbor 198.51.100.1 prefix-list TRANSIT-IN in\n"
        " neighbor 198.51.100.1 maximum-prefix 50000"
    )
    assert good["vendor"] == "iosxe" and good["routing_score"] == 100 and good["manrs_ready"] is True

    bad = B.audit_bgp_routing("router bgp 65001\n neighbor 198.51.100.1 remote-as 65002")
    assert bad["manrs_ready"] is False and bad["routing_score"] < 30
    md = B.render_bgp_routing_markdown(bad)
    assert "RFC 7454" in md and "rpki_origin_validation" in md
