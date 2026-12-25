"""Unit tests for NTP, NTS & Network Time-Synchronization Security Auditor."""
import pytest
from app.p4 import fw_ntp_time_security as NTP


def test_ntp_time_security_hardened_and_unauthenticated():
    good = NTP.audit_ntp_time_security(
        "clock timezone UTC 0 0\n"
        "service timestamps log datetime msec show-timezone\n"
        "ntp logging\n"
        "ntp authenticate\n"
        "ntp authentication-key 1 sha256 REDACTED\n"
        "ntp trusted-key 1\n"
        "ntp source Loopback0\n"
        "ntp access-group peer NTP-PEERS\n"
        "ntp server vrf Mgmt-intf 192.0.2.10 key 1\n"
        "ntp server vrf Mgmt-intf 192.0.2.11 key 1\n"
    )
    assert good["vendor"] == "cisco_iosxe"
    assert good["time_sync_score"] == 100
    assert good["time_sync_grade"] == "A"
    assert good["nist_au8_ready"] is True
    assert good["ntp_server_count"] == 2

    bad = NTP.audit_ntp_time_security(
        "ntp server 198.51.100.123\nenable monitor\n"
    )
    assert bad["nist_au8_ready"] is False
    assert bad["time_sync_score"] == 0
    assert bad["time_sync_grade"] == "F"
    md = NTP.render_ntp_time_security_markdown(bad)
    assert "NIST AU-8" in md
    assert "ntp_crypto_auth_nts_or_sha256" in md


def test_ntp_time_security_empty_raises():
    with pytest.raises(ValueError):
        NTP.audit_ntp_time_security(" ")
