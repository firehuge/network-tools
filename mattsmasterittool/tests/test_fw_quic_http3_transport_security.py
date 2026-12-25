"""Unit tests for HTTP/3, QUIC (UDP/443) & Encrypted Transport Inspection Security Auditor."""
import pytest
from app.p4 import fw_quic_http3_transport_security as QUIC


def test_quic_http3_hardened_and_weak():
    hardened = (
        "set rulebase security rules block-quic application quic action deny\n"
        "quic-retry amplification-limit udp-flood-protect\n"
        "tls-1.3 aes-256-gcm alpn-strict\n"
        "no-0rtt anti-replay\n"
        "url-filtering dlp-profile wildfire\n"
        "log-setting siem quic-log\n"
    )
    res = QUIC.audit_quic_http3_transport(hardened)
    assert res["vendor"] == "palo_alto_panos"
    assert res["quic_security_score"] == 100
    assert res["quic_security_grade"] == "A"
    assert res["quic_visibility_ready"] is True
    md = QUIC.render_quic_http3_markdown(res)
    assert "HTTP/3, QUIC (UDP/443) & Encrypted Transport Inspection Audit" in md

    weak = "set rulebase security rules allow-quic quic-bypass enable\n"
    bad = QUIC.audit_quic_http3_transport(weak)
    assert bad["quic_security_score"] < 40
    assert bad["quic_visibility_ready"] is False


def test_quic_http3_empty_raises():
    with pytest.raises(ValueError):
        QUIC.audit_quic_http3_transport("")
