"""Unit tests for SSL-VPN & Remote-Access Edge Appliance Hardening Auditor."""
import pytest
from app.p4 import fw_ssl_vpn_edge as SSLVPN


def test_ssl_vpn_hardened_and_weak():
    good = SSLVPN.audit_ssl_vpn_edge(
        "globalprotect portal CORP-GP\n"
        " saml fido2 certificate-profile CORP-PKI\n"
        " min-tls-ver 1.3 aes-256-gcm\n"
        " full-tunnel vpn-acl least-privilege\n"
        " hip-profile EDR-MANAGED\n"
        " mgmt-interface-isolated disable-external-admin\n"
        " login-lockout syslog siem\n"
    )
    assert good["vendor"] == "paloalto_globalprotect"
    assert good["ssl_vpn_score"] == 100
    assert good["ssl_vpn_grade"] == "A"
    assert good["cisa_ed_2401_ready"] is True

    bad = SSLVPN.audit_ssl_vpn_edge(
        "local-auth-only\n"
        "tlsv1.0 rc4\n"
        "permit ip any any\n"
        "admin-on-vpn-interface\n"
    )
    assert bad["cisa_ed_2401_ready"] is False
    assert bad["ssl_vpn_score"] == 0
    assert bad["ssl_vpn_grade"] == "F"
    md = SSLVPN.render_ssl_vpn_edge_markdown(bad)
    assert "ED 24-01" in md
    assert "phishing_resistant_mfa_or_client_cert" in md


def test_ssl_vpn_empty_raises():
    with pytest.raises(ValueError):
        SSLVPN.audit_ssl_vpn_edge(" ")
