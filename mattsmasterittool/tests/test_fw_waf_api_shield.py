"""Unit tests for Multi-Vendor WAF, Reverse-Proxy & OWASP API Security Auditor."""
from app.p4 import fw_waf_api_shield as W


def test_waf_api_hardened_and_detect_only():
    good = W.audit_waf_api_shield(
        "SecRuleEngine On\n"
        "Include /etc/modsecurity/owasp_crs/*.conf\n"
        "limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;\n"
        "limit_except GET POST { deny all; }\n"
        "add_header Strict-Transport-Security max-age=31536000;\n"
        "server_tokens off;"
    )
    assert good["vendor"] == "modsecurity" and good["waf_score"] == 100 and good["pci_waf_ready"] is True

    bad = W.audit_waf_api_shield("SecRuleEngine DetectionOnly")
    assert bad["pci_waf_ready"] is False and bad["waf_score"] == 0
    md = W.render_waf_api_markdown(bad)
    assert "PCI-DSS 4.0 Req 6.4.2" in md and "waf_blocking_mode_active" in md
