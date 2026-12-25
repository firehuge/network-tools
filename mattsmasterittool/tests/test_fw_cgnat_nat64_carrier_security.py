"""Unit tests for Carrier-Grade NAT (CGNAT / NAT64 / DNS64) Security Auditor."""
import pytest
from app.p4 import fw_cgnat_nat64_carrier_security as CGN


def test_cgnat_nat64_hardened_and_weak():
    hardened = (
        "f5 big-ip lsn-pool port-block-allocation deterministic-nat\n"
        "rfc6598 urpf-strict bogon-filter\n"
        "max-ports-per-user 512 session-quota\n"
        "nat64 dns64 rfc6052 dnssec-aware\n"
        "alg pptp disable sip-alg disable\n"
        "ipfix hsl-syslog redundant-collector siem\n"
    )
    res = CGN.audit_cgnat_nat64_carrier(hardened)
    assert res["vendor"] == "f5_bigip_cgnat"
    assert res["cgnat_security_score"] == 100
    assert res["cgnat_security_grade"] == "A"
    assert res["rfc6888_ready"] is True
    md = CGN.render_cgnat_nat64_markdown(res)
    assert "Carrier-Grade NAT (CGNAT / NAT64 / DNS64) Security Audit" in md

    weak = "f5 big-ip nat-logging disable\n"
    bad = CGN.audit_cgnat_nat64_carrier(weak)
    assert bad["cgnat_security_score"] < 40
    assert bad["rfc6888_ready"] is False


def test_cgnat_nat64_empty_raises():
    with pytest.raises(ValueError):
        CGN.audit_cgnat_nat64_carrier("")
