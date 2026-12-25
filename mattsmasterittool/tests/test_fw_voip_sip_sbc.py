"""Unit tests for VoIP, SIP Trunking & SBC Firewall Security Auditor."""
import pytest
from app.p4 import fw_voip_sip_sbc as VOIP


def test_voip_sbc_hardened_and_plaintext_alg():
    good = VOIP.audit_voip_sip_sbc(
        "voice service voip\n"
        " no ip nat service sip udp port 5060\n"
        " sip-tls transport tls port 5061\n"
        " srtp media-encryption srtp\n"
        " b2bua topology-hiding strip-user-agent\n"
        " voice-vlan 120 dscp ef\n"
        " toll-fraud invite-rate-limit 20 mtls stir-shaken\n"
        " cdr syslog siem\n"
    )
    assert good["vendor"] == "cisco_cube"
    assert good["voip_score"] == 100
    assert good["voip_grade"] == "A"
    assert good["nist_800_58_ready"] is True

    bad = VOIP.audit_voip_sip_sbc(
        "sip-alg enable\n"
        "rtp-only udp 5060 only\n"
    )
    assert bad["nist_800_58_ready"] is False
    assert bad["voip_score"] == 0
    assert bad["voip_grade"] == "F"
    md = VOIP.render_voip_sip_sbc_markdown(bad)
    assert "NIST SP 800-58" in md
    assert "sip_tls_and_srtp_encryption" in md


def test_voip_empty_raises():
    with pytest.raises(ValueError):
        VOIP.audit_voip_sip_sbc(" ")
