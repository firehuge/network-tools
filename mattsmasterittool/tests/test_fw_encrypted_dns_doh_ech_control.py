"""Unit tests for Encrypted DNS (DoH/DoT/DoQ) & TLS ECH Egress Control Auditor."""
import pytest
from app.p4 import fw_encrypted_dns_doh_ech_control as DOH


def test_encrypted_dns_doh_ech_hardened_and_weak():
    hardened = (
        "set rulebase security rules block-doh action deny application dns-over-https\n"
        "protective-dns dns-sinkhole dnssec-validation\n"
        "block-ech strip-ech\n"
        "use-application-dns.net canary-nxdomain gpo-dns-lock\n"
        "dns-tunnel dga-detect log-setting siem\n"
        "approved-resolver-list exception-expiry 90d\n"
    )
    res = DOH.audit_encrypted_dns_doh_ech(hardened)
    assert res["vendor"] == "palo_alto_panos"
    assert res["encrypted_dns_score"] == 100
    assert res["encrypted_dns_grade"] == "A"
    assert res["nsa_doh_ready"] is True
    md = DOH.render_encrypted_dns_doh_ech_markdown(res)
    assert "Encrypted DNS (DoH/DoT/DoQ) & TLS ECH Egress Control Audit" in md

    weak = "set rulebase security rules allow-all-doh allow any dns-over-https\n"
    bad = DOH.audit_encrypted_dns_doh_ech(weak)
    assert bad["encrypted_dns_score"] < 40
    assert bad["nsa_doh_ready"] is False


def test_encrypted_dns_doh_ech_empty_raises():
    with pytest.raises(ValueError):
        DOH.audit_encrypted_dns_doh_ech("")
