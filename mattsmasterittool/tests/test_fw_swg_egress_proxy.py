"""Unit tests for Secure Web Gateway (SWG) & Egress Proxy Auditor."""
import pytest
from app.p4 import fw_swg_egress_proxy as SWG


def test_swg_egress_proxy_hardened_and_open_proxy():
    good = SWG.audit_swg_egress_proxy(
        "# Zscaler ZIA Egress Policy\n"
        "default_action deny\n"
        "block_direct_egress enabled\n"
        "url_category malware phishing command-and-control newly_registered proxy_avoidance action block\n"
        "ssl_inspect enabled\n"
        "block-untrusted-issuer true\n"
        "sandbox enabled\n"
        "dlp tenant_restriction enabled\n"
        "auth saml\n"
        "nanolog siem forwarding\n"
        "block_quic true\n"
        "block_doh true\n"
    )
    assert good["vendor"] == "zscaler"
    assert good["swg_score"] == 100
    assert good["swg_grade"] == "A"
    assert good["tic3_egress_ready"] is True

    bad = SWG.audit_swg_egress_proxy(
        "# Squid misconfigured open proxy\n"
        "http_access allow all\n"
    )
    assert bad["vendor"] == "squid"
    assert bad["tic3_egress_ready"] is False
    assert bad["swg_score"] == 0
    assert bad["swg_grade"] == "F"
    md = SWG.render_swg_egress_proxy_markdown(bad)
    assert "CISA TIC 3.0" in md
    assert "default_deny_and_no_open_proxy" in md


def test_swg_empty_raises():
    with pytest.raises(ValueError):
        SWG.audit_swg_egress_proxy(" ")
