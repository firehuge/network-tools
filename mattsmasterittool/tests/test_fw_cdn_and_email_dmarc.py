"""Unit tests for CDN/Origin-Shield and Secure Email Gateway/DMARC Auditors."""
import pytest
from app.p4 import fw_cdn_edge_bot_shield as CDN
from app.p4 import fw_email_gateway_dmarc as SEG


def test_cdn_edge_hardened_and_bypassed():
    good = CDN.audit_cdn_edge_bot_shield(
        "# Cloudflare strict edge\n"
        "authenticated-origin-pulls origin-mtls\n"
        "ssl strict min-tls 1.3\n"
        "bot-management rate-limit\n"
        "waf block owasp-crs block\n"
        "strict-transport-security cache-control no-store\n"
        "logpush siem\n"
    )
    assert good["vendor"] == "cloudflare"
    assert good["cdn_edge_score"] == 100
    assert good["origin_shield_ready"] is True

    bad = CDN.audit_cdn_edge_bot_shield("origin-public-any\nssl flexible\n")
    assert bad["origin_shield_ready"] is False
    assert bad["cdn_edge_score"] == 0
    assert "origin_shield_and_mtls_lockdown" in CDN.render_cdn_edge_bot_shield_markdown(bad)

    with pytest.raises(ValueError):
        CDN.audit_cdn_edge_bot_shield(" ")


def test_email_gateway_dmarc_hardened_and_open_relay():
    good = SEG.audit_email_gateway_dmarc(
        "# Proofpoint + DNS BOD 18-01\n"
        "v=DMARC1; p=reject; rua=mailto:dmarc@example.org\n"
        "v=spf1 include:_spf.example.org -all\n"
        "v=DKIM1; dkim-signing rsa-2048\n"
        "mta-sts mode: enforce tls 1.3\n"
        "reject_unauth_destination\n"
        "url-rewrite attachment-sandbox\n"
        "v=TLSRPTv1 syslog siem\n"
    )
    assert good["vendor"] == "proofpoint"
    assert good["email_sec_score"] == 100
    assert good["bod_18_01_ready"] is True

    bad = SEG.audit_email_gateway_dmarc("v=DMARC1; p=none;\nv=spf1 +all\nopen-relay\n")
    assert bad["bod_18_01_ready"] is False
    assert bad["email_sec_score"] == 0
    assert "CISA BOD 18-01" in SEG.render_email_gateway_dmarc_markdown(bad)

    with pytest.raises(ValueError):
        SEG.audit_email_gateway_dmarc(" ")
