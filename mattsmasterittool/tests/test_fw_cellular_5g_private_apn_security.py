"""Unit tests for Private 5G / LTE APN, MEC & GTP/PFCP Firewall Security Auditor."""
import pytest
from app.p4 import fw_cellular_5g_private_apn_security as G5


def test_private_5g_hardened_and_weak():
    hardened = (
        "set profiles gtp 5g-strict gtp-in-gtp drop\n"
        "set profiles pfcp inspect strict\n"
        "# 5G-AKA SUCI NEA2 NIA2 private-apn s-nssai vrf 5g-slice\n"
        "# n3-ipsec ikev2 signaling-storm rate-limit log-setting siem\n"
    )
    res = G5.audit_private_5g_gtp_firewall(hardened)
    assert res["vendor"] == "paloalto_5g_ngfw"
    assert res["private_5g_score"] == 100
    assert res["private_5g_grade"] == "A"
    assert res["cisa_5g_ready"] is True
    md = G5.render_private_5g_gtp_markdown(res)
    assert "Private 5G / LTE APN, MEC & GTP/PFCP Firewall Audit" in md

    weak = "set profiles gtp default nea0 null-cipher allow\n"
    bad = G5.audit_private_5g_gtp_firewall(weak)
    assert bad["private_5g_score"] < 40
    assert bad["cisa_5g_ready"] is False


def test_private_5g_empty_raises():
    with pytest.raises(ValueError):
        G5.audit_private_5g_gtp_firewall("")
