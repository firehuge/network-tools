"""Unit tests for Network AAA, TACACS+, RADIUS/RadSec & 802.1X Auditor."""
import pytest
from app.p4 import fw_aaa_radius_tacacs as AAA


def test_aaa_hardened_and_weak_local_only():
    good = AAA.audit_aaa_radius_tacacs(
        "aaa new-model\n"
        "tacacs server ISE-1\n"
        " address ipv4 198.51.100.10\n"
        " key 6 ENC_AES_KEY_EXAMPLE\n"
        "tacacs server ISE-2\n"
        " address ipv4 198.51.100.11\n"
        " key 6 ENC_AES_KEY_EXAMPLE\n"
        "aaa authorization commands 15 default group tacacs+ local\n"
        "aaa accounting commands 15 default start-stop group tacacs+\n"
        "dot1x system-auth-control\n"
        "eap-tls certificate-profile CORP-PKI\n"
        "login block-for 300 attempts 5 within 60\n"
    )
    assert good["vendor"] == "cisco"
    assert good["aaa_score"] == 100
    assert good["aaa_grade"] == "A"
    assert good["stig_aaa_ready"] is True

    bad = AAA.audit_aaa_radius_tacacs(
        "no aaa new-model\n"
        "radius-server key testing123\n"
        "mschapv2\n"
    )
    assert bad["stig_aaa_ready"] is False
    assert bad["aaa_score"] == 0
    assert bad["aaa_grade"] == "F"
    md = AAA.render_aaa_radius_tacacs_markdown(bad)
    assert "DISA STIG" in md
    assert "centralized_aaa_with_fallback" in md


def test_aaa_empty_raises():
    with pytest.raises(ValueError):
        AAA.audit_aaa_radius_tacacs(" ")
