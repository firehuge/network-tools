"""Unit tests for IP Multicast, PIM-SM/SSM & IGMP Snooping Security Auditor."""
import pytest
from app.p4 import fw_multicast_pim_igmp_security as MC


def test_multicast_hardened_and_weak_configs():
    hardened = (
        "ip multicast-routing\n"
        "ip pim ssm range 232.0.0.0/8\n"
        "ip pim rp-address 198.51.100.1\n"
        "ip pim rp-announce-filter rp-list RP-ALLOW\n"
        "ip pim bsr-candidate-filter BSR-ALLOW\n"
        "ip msdp sa-limit 203.0.113.1 500\n"
        "ip igmp snooping\n"
        "ip igmp snooping querier guard\n"
        "interface GigabitEthernet0/1\n"
        " ip multicast boundary MCAST-EDGE\n"
        " ip multicast ttl-threshold 32\n"
        " ip multicast rpf-check\n"
        " ip multicast rate-limit 10000\n"
        " ip pim neighbor authentication hmac-sha-256\n"
        "logging host 198.51.100.50\n"
    )
    res = MC.audit_multicast_pim_igmp_security(hardened)
    assert res["vendor"] == "cisco_iosxe_nxos"
    assert res["multicast_score"] == 100
    assert res["multicast_grade"] == "A"
    assert res["stig_multicast_ready"] is True
    md = MC.render_multicast_pim_igmp_markdown(res)
    assert "IP Multicast, PIM-SM/SSM & IGMP Snooping Security Audit" in md
    assert "100 / 100 (A)" in md

    weak = (
        "ip multicast-routing\n"
        "interface GigabitEthernet0/1\n"
        " ip pim sparse-mode\n"
        " ip igmp version 2\n"
        "ip pim rp-address 203.0.113.9\n"
    )
    bad = MC.audit_multicast_pim_igmp_security(weak)
    assert bad["multicast_score"] < 40
    assert bad["stig_multicast_ready"] is False
    assert len(bad["recommendations"]) >= 4


def test_multicast_empty_raises():
    with pytest.raises(ValueError):
        MC.audit_multicast_pim_igmp_security("")
