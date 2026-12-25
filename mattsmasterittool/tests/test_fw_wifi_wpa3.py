"""Unit tests for Enterprise Wi-Fi & WPA3-Enterprise Security Auditor."""
import pytest
from app.p4 import fw_wifi_wpa3 as W


def test_wifi_wpa3_hardened_and_legacy_weak():
    good = W.audit_wifi_wpa3(
        "wlan Corp-WPA3 10 Corp-WPA3\n"
        " security wpa wpa3 enterprise 192-bit eap-tls\n"
        " security pmf mandatory\n"
        " peer-to-peer blocking drop\n"
        " wids rogue-detection enable\n"
        " radius accounting radsec\n"
    )
    assert good["vendor"] == "cisco_wlc"
    assert good["wifi_score"] == 100
    assert good["wifi_grade"] == "A"
    assert good["nist_wifi_ready"] is True

    bad = W.audit_wifi_wpa3(
        "wlan ssid-profile Legacy-Corp\n"
        " opmode opensystem\n"
        " tkip enable\n"
    )
    assert bad["vendor"] == "aruba"
    assert bad["nist_wifi_ready"] is False
    assert bad["wifi_score"] == 0
    assert bad["wifi_grade"] == "F"
    md = W.render_wifi_wpa3_markdown(bad)
    assert "NIST SP 800-153" in md
    assert "no_legacy_wep_tkip_open_corp" in md
    assert "pmf_80211w_required" in md


def test_wifi_empty_raises():
    with pytest.raises(ValueError):
        W.audit_wifi_wpa3("   ")
