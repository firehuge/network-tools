"""Unit tests for Network Packet Broker (NPB), TAP/SPAN & Visibility Fabric Auditor."""
import pytest
from app.p4 import fw_packet_broker_tap as NPB


def test_packet_broker_hardened_and_disabled():
    good = NPB.audit_packet_broker_tap(
        "gigavue-hc3\n"
        " passive-tap network-port 1/1/x1\n"
        " gsop alias DEDUP-MASK dedup payload-mask ssl-decrypt\n"
        " port-group NDR-FARM load-balance\n"
        " tool-port 1/1/x2 rx-only tx-disable\n"
        " vrf mgmt tacacs rbac\n"
        " logging host 203.0.113.50 syslog siem drop-alert\n"
    )
    assert good["vendor"] == "gigamon_gigavue"
    assert good["visibility_score"] == 100
    assert good["visibility_grade"] == "A"
    assert good["tic3_visibility_ready"] is True

    bad = NPB.audit_packet_broker_tap("no monitor session 1\n")
    assert bad["tic3_visibility_ready"] is False
    assert bad["visibility_score"] == 0
    assert bad["visibility_grade"] == "F"
    md = NPB.render_packet_broker_tap_markdown(bad)
    assert "SI-4" in md
    assert "passive_tap_or_erspan_chokepoint_mirroring" in md


def test_packet_broker_empty_raises():
    with pytest.raises(ValueError):
        NPB.audit_packet_broker_tap(" ")
