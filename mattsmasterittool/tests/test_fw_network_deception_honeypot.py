"""Unit tests for Network Deception, Canary Tokens & Internal Honeypot Containment Auditor."""
import pytest
from app.p4 import fw_network_deception_honeypot as DEC


def test_deception_hardened_and_weak():
    hardened = (
        "thinkst canary decoy vlan 192.0.2.50\n"
        " egress-deny no-internet-escape\n"
        " lateral-movement containment acl isolation-vlan\n"
        " synthetic canary-token no-production-credentials\n"
        " soar nac quarantine isolate-on-touch\n"
        " oob-mgmt deception management separated\n"
        " high-fidelity webhook siem alert\n"
    )
    res = DEC.audit_network_deception_honeypot(hardened)
    assert res["vendor"] == "thinkst_canary"
    assert res["deception_score"] == 100
    assert res["deception_grade"] == "A"
    assert res["mitre_engage_ready"] is True
    md = DEC.render_network_deception_markdown(res)
    assert "Network Deception, Canary Tokens & Internal Honeypot Containment Audit" in md

    weak = "honeypot decoy legacy 198.51.100.20\n permit any outbound\n"
    bad = DEC.audit_network_deception_honeypot(weak)
    assert bad["deception_score"] < 40
    assert bad["mitre_engage_ready"] is False


def test_deception_empty_raises():
    with pytest.raises(ValueError):
        DEC.audit_network_deception_honeypot("")
