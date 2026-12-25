"""Unit tests for OSPF & IS-IS IGP Routing Security Auditor."""
import pytest
from app.p4 import fw_igp_ospf_isis_security as IGP


def test_igp_hardened_and_weak_configs():
    hardened = (
        "key chain OSPF-KC\n"
        " key 1\n"
        "  cryptographic-algorithm hmac-sha-256\n"
        "  send-lifetime 00:00:00 Jan 1 2026 duration 7776000\n"
        "  accept-lifetime 00:00:00 Jan 1 2026 duration 8640000\n"
        "router ospf 10\n"
        " passive-interface default\n"
        " no passive-interface GigabitEthernet0/0\n"
        " bfd all-interfaces\n"
        " ttl-security all-interfaces hops 1\n"
        " max-lsa 12000\n"
        " area 10 nssa\n"
        " log-adjacency-changes detail\n"
    )
    res = IGP.audit_igp_ospf_isis_security(hardened)
    assert res["vendor"] == "cisco_iosxe_nxos"
    assert res["igp_security_score"] == 100
    assert res["igp_security_grade"] == "A"
    assert res["stig_igp_ready"] is True
    md = IGP.render_igp_ospf_isis_markdown(res)
    assert "OSPF & IS-IS IGP Routing Security Audit" in md
    assert "100 / 100 (A)" in md

    weak = (
        "router ospf 1\n"
        " area 0 authentication simple\n"
        " network 198.51.100.0 0.0.0.255 area 0\n"
    )
    bad = IGP.audit_igp_ospf_isis_security(weak)
    assert bad["igp_security_score"] < 40
    assert bad["stig_igp_ready"] is False
    assert len(bad["recommendations"]) >= 4


def test_igp_empty_raises():
    with pytest.raises(ValueError):
        IGP.audit_igp_ospf_isis_security("")
