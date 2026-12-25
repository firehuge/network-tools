"""Unit tests for LEO Satellite / Starlink, Cellular Failover & Hybrid Remote WAN Security Auditor."""
import pytest
from app.p4 import fw_satellite_starlink_wan_security as SAT


def test_satellite_wan_hardened_and_weak():
    hardened = (
        "starlink terminal remote-site 203.0.113.10\n"
        " overlay ipsec wireguard sd-wan encryption\n"
        " management disabled on wan cgnat\n"
        " sla failover bgp path-failover\n"
        " tamper detection rogue-ap isolation\n"
        " backup-path dns inspection swg\n"
        " syslog siem failover-log\n"
    )
    res = SAT.audit_satellite_starlink_wan(hardened)
    assert res["vendor"] == "starlink_leo"
    assert res["satellite_wan_score"] == 100
    assert res["satellite_wan_grade"] == "A"
    assert res["cisa_satwan_ready"] is True
    md = SAT.render_satellite_wan_markdown(res)
    assert "Hybrid Remote WAN Security Audit" in md

    weak = "starlink terminal legacy 192.0.2.77\n direct internet breakout\n"
    bad = SAT.audit_satellite_starlink_wan(weak)
    assert bad["satellite_wan_score"] < 40
    assert bad["cisa_satwan_ready"] is False


def test_satellite_wan_empty_raises():
    with pytest.raises(ValueError):
        SAT.audit_satellite_starlink_wan("")
