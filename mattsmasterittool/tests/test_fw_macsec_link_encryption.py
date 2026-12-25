"""Unit tests for IEEE 802.1AE MACsec L2 Link Encryption & MKA Auditor."""
import pytest
from app.p4 import fw_macsec_link_encryption as MACSEC


def test_macsec_hardened_and_cleartext_fallback():
    good = MACSEC.audit_macsec_link_encryption(
        "mka policy CORP-MACSEC\n"
        " macsec-cipher-suite gcm-aes-xpn-256\n"
        " security-policy must-secure\n"
        " confidentiality-offset 0\n"
        " replay-protection window-size 64\n"
        " sak-rekey interval 3600\n"
        "key chain MACSEC-KC macsec\n"
        " send-lifetime 00:00:00 Jan 1 2026 duration 86400\n"
        "logging host 203.0.113.50 syslog siem\n"
    )
    assert good["vendor"] == "cisco_iosxe_nxos"
    assert good["macsec_score"] == 100
    assert good["macsec_grade"] == "A"
    assert good["csfc_l2_ready"] is True

    bad = MACSEC.audit_macsec_link_encryption(
        "mka policy WEAK\n"
        " security-policy should-secure\n"
        " confidentiality-offset 50\n"
        " no replay-protection\n"
    )
    assert bad["csfc_l2_ready"] is False
    assert bad["macsec_score"] == 0
    assert bad["macsec_grade"] == "F"
    md = MACSEC.render_macsec_link_encryption_markdown(bad)
    assert "802.1AE" in md
    assert "mka_must_secure_no_cleartext_fallback" in md


def test_macsec_empty_raises():
    with pytest.raises(ValueError):
        MACSEC.audit_macsec_link_encryption(" ")
