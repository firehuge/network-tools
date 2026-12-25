"""Unit tests for NGFW IDS/IPS & Threat-Prevention Posture Auditor."""
import pytest
from app.p4 import fw_ips_threat_prev as IPS


def test_ips_hardened_and_detect_only_bypass():
    good = IPS.audit_ips_threat_prev(
        "# PAN-OS Threat Prevention Profile\n"
        "set profiles vulnerability STRICT rules crit-high action reset-both packet-capture single-packet\n"
        "set profiles spyware STRICT botnet-domains dns-sinkhole action sinkhole\n"
        "set profiles virus STRICT wildfire action reset-both\n"
        "set deviceconfig system update-schedule threats recurring hourly\n"
        "set log-forwarding SIEM-PROFILE syslog\n"
    )
    assert good["vendor"] == "panos"
    assert good["ips_score"] == 100
    assert good["ips_grade"] == "A"
    assert good["inline_prevention_ready"] is True

    bad = IPS.audit_ips_threat_prev(
        "mode: detect\n"
        "ips-bypass all\n"
        "auto-update disable\n"
    )
    assert bad["inline_prevention_ready"] is False
    assert bad["ips_score"] == 0
    assert bad["ips_grade"] == "F"
    md = IPS.render_ips_threat_prev_markdown(bad)
    assert "PCI-DSS 4.0" in md
    assert "inline_ips_prevention_active" in md


def test_ips_empty_raises():
    with pytest.raises(ValueError):
        IPS.audit_ips_threat_prev("")
