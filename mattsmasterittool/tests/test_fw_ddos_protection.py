"""Unit tests for Multi-Vendor Firewall DDoS, Zone-Protection & Flood Rate-Limiting Auditor."""
from app.p4 import fw_ddos_protection as D


def test_ddos_hardened_and_exposed():
    good = D.audit_ddos_protection(
        "set network profiles zone-protection-profile wan-protect flood tcp-syn red activate-rate 1000 syn-cookie\n"
        "set network profiles zone-protection-profile wan-protect flood udp-flood enable yes\n"
        "set network profiles zone-protection-profile wan-protect scan tcp-port-scan action block-ip\n"
        "set network profiles zone-protection-profile wan-protect discard-spoofed-ip-address yes\n"
        "set network profiles zone-protection-profile wan-protect discard-overlapping-tcp-segment-mismatch yes\n"
        "set rulebase dos-policy rate-limit 5000"
    )
    assert good["vendor"] == "panos" and good["ddos_score"] == 100 and good["sc5_ddos_ready"] is True

    bad = D.audit_ddos_protection("set deviceconfig system hostname edge-fw-01")
    assert bad["sc5_ddos_ready"] is False and bad["ddos_score"] == 0
    md = D.render_ddos_protection_markdown(bad)
    assert "NIST SP 800-53 SC-5" in md and "syn_flood_protection" in md
