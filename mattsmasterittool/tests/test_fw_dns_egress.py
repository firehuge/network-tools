"""Unit tests for Multi-Vendor DNS Security, DoT/DoH & Egress Filtering Auditor."""
from app.p4 import fw_dns_egress as D


def test_dns_egress_hardened_and_exposed():
    good = D.audit_dns_egress(
        "set profiles spyware strict botnet-domains dns-security sinkhole\n"
        "set system dns-over-tls port 853 dnssec-validation yes\n"
        "set rulebase security rules block-rogue-dns action deny service port 53"
    )
    assert good["vendor"] == "panos" and good["dns_egress_score"] == 100 and good["protective_dns_ready"] is True

    bad = D.audit_dns_egress("/ip dns set allow-remote-requests=yes\npermit ip any any")
    assert bad["protective_dns_ready"] is False and bad["dns_egress_score"] < 30
    md = D.render_dns_egress_markdown(bad)
    assert "CISA Protective DNS" in md and "no_open_wan_resolver" in md
