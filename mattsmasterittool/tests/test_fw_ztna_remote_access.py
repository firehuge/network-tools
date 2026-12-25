"""Unit tests for Multi-Vendor ZTNA, GlobalProtect & Remote-Access VPN Auditor."""
from app.p4 import fw_ztna_remote_access as Z


def test_ztna_remote_hardened_and_weak():
    good = Z.audit_ztna_remote_access(
        "set global-protect global-protect-portal gp-corp client-auth saml-mfa certificate-profile corp-ca\n"
        "set global-protect global-protect-gateway gw-corp hip-profiles strict-edr\n"
        "set global-protect global-protect-gateway gw-corp inactivity-logout 30\n"
        "set global-protect global-protect-gateway gw-corp no-direct-access-to-local-network yes"
    )
    assert good["vendor"] == "panos" and good["ztna_score"] == 100 and good["ztna_ready"] is True

    bad = Z.audit_ztna_remote_access("config vpn ssl settings\n set ssl-min-proto-ver tls1-0\n permit ip any any")
    assert bad["ztna_ready"] is False and bad["ztna_score"] < 20
    md = Z.render_ztna_remote_markdown(bad)
    assert "CISA ZTMM" in md and "phishing_resistant_mfa_or_cert" in md
