"""Unit tests for Load Balancer, ADC & Reverse-Proxy Security Auditor."""
import pytest
from app.p4 import fw_adc_loadbalancer as ADC


def test_adc_hardened_f5_and_weak_haproxy():
    good = ADC.audit_adc_loadbalancer(
        "ltm virtual /Common/app-https {\n"
        "  profiles { /Common/client-ssl-tls13 { options { no-sslv3 no-tlsv1 no-tlsv11 } } /Common/serverssl {} }\n"
        "  persist { /Common/cookie-httponly-secure { cookie-encryption required } }\n"
        "  insert-xforwarded-for enabled\n"
        "  connection-limit 5000\n"
        "}\n"
        "ltm pool /Common/app-pool { monitor /Common/https_health }\n"
    )
    assert good["vendor"] == "f5_bigip"
    assert good["adc_score"] == 100
    assert good["adc_grade"] == "A"
    assert good["adc_hardened_ready"] is True

    bad = ADC.audit_adc_loadbalancer(
        "frontend web_in\n"
        "  bind *:443 ssl crt /etc/ssl/site.pem sslv3 tlsv1.0\n"
        "backend web_pool\n"
        "  server s1 198.51.100.10:80\n"
    )
    assert bad["vendor"] == "haproxy"
    assert bad["adc_hardened_ready"] is False
    assert bad["adc_score"] == 0
    assert bad["adc_grade"] == "F"
    md = ADC.render_adc_loadbalancer_markdown(bad)
    assert "NIST SP 800-52r2" in md
    assert "modern_tls_ciphers_only" in md
    assert "backend_reencryption_or_mtls" in md


def test_adc_empty_raises():
    with pytest.raises(ValueError):
        ADC.audit_adc_loadbalancer("   ")
