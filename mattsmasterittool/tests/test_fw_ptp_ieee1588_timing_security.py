"""Unit tests for Precision Time Protocol (PTP / IEEE 1588v2) & PNT Timing Security Auditor."""
import pytest
from app.p4 import fw_ptp_ieee1588_timing_security as PTP


def test_ptp_ieee1588_hardened_and_weak():
    hardened = (
        "meinberg lantime prong-a authentication-tlv hmac-sha256\n"
        "master-only bmca-lock announce-drop\n"
        "anti-spoof gnss-jam-detect rubidium eprtc\n"
        "ptp-vlan boundary-clock hardware-timestamp\n"
        "oob-vrf tacacs tls-1.3\n"
        "syslog siem offset-alarm holdover-trap\n"
    )
    res = PTP.audit_ptp_ieee1588_timing(hardened)
    assert res["vendor"] == "meinberg_lantime"
    assert res["ptp_security_score"] == 100
    assert res["ptp_security_grade"] == "A"
    assert res["cisa_pnt_ready"] is True
    md = PTP.render_ptp_ieee1588_markdown(res)
    assert "Precision Time Protocol (PTP / IEEE 1588v2) & PNT Timing Security Audit" in md

    weak = "meinberg ptp-auth disable\n"
    bad = PTP.audit_ptp_ieee1588_timing(weak)
    assert bad["ptp_security_score"] < 40
    assert bad["cisa_pnt_ready"] is False


def test_ptp_ieee1588_empty_raises():
    with pytest.raises(ValueError):
        PTP.audit_ptp_ieee1588_timing("")
