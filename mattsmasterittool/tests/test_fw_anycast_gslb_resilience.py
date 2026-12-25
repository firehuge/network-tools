"""Unit tests for GSLB & Anycast BGP/DNS Multi-Region Resilience Auditor."""
import pytest
from app.p4 import fw_anycast_gslb_resilience as GSLB


def test_gslb_hardened_and_weak():
    hardened = (
        "gtm wideip a app.example.org\n"
        " monitor https-health-check\n"
        " ttl 30\n"
        " iquery tls 1.3 dnssec\n"
        " anycast scrubbing flowspec\n"
        " multi-region quorum active-active\n"
        " remote-logging syslog siem\n"
    )
    res = GSLB.audit_anycast_gslb_resilience(hardened)
    assert res["vendor"] == "f5_bigip_dns"
    assert res["gslb_resilience_score"] == 100
    assert res["gslb_resilience_grade"] == "A"
    assert res["cp10_gslb_ready"] is True
    md = GSLB.render_anycast_gslb_markdown(res)
    assert "GSLB & Anycast BGP/DNS Multi-Region Resilience Audit" in md

    weak = "gtm wideip a legacy.example.org\n ttl 3600\n"
    bad = GSLB.audit_anycast_gslb_resilience(weak)
    assert bad["gslb_resilience_score"] < 40
    assert bad["cp10_gslb_ready"] is False


def test_gslb_empty_raises():
    with pytest.raises(ValueError):
        GSLB.audit_anycast_gslb_resilience("")
