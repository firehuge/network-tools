"""Unit tests for v10.8.0 Firewall Suite (DCI Dark-Fiber MACsec, HTTP/3 QUIC Bypass, Deception Honeypot VLAN, LEO/5G WAN Failover)."""
from app.p4.fw_enterprise_dci_dark_fiber_macsec_aes256_gcm_auditor import audit_dci_dark_fiber_macsec, render_markdown as md_dci
from app.p4.fw_enterprise_http3_quic_udp443_inspection_bypass_auditor import audit_http3_quic_inspection, render_markdown as md_quic
from app.p4.fw_enterprise_network_deception_honeypot_canary_vlan_auditor import audit_deception_honeypot_containment, render_markdown as md_dec
from app.p4.fw_enterprise_satellite_starlink_lte_5g_failover_wan_security_auditor import audit_leo_satellite_5g_failover, render_markdown as md_leo


def test_dci_dark_fiber_macsec_auditor():
    rep = audit_dci_dark_fiber_macsec()
    assert rep["total_circuits"] == 2
    assert rep["critical_circuits"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Data Center Interconnect (DCI) Dark-Fiber / DWDM MACsec AES-256-GCM Audit" in md_dci(rep)


def test_http3_quic_inspection_auditor():
    rep = audit_http3_quic_inspection()
    assert rep["total_firewalls"] == 2
    assert rep["critical_firewalls"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise HTTP/3 & QUIC (UDP/443) TLS-Inspection Bypass Governance Audit" in md_quic(rep)


def test_deception_honeypot_containment_auditor():
    rep = audit_deception_honeypot_containment()
    assert rep["total_fabrics"] == 2
    assert rep["critical_fabrics"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Network Deception, Honeypot & Canary Decoy VLAN Containment Audit" in md_dec(rep)


def test_leo_satellite_5g_failover_auditor():
    rep = audit_leo_satellite_5g_failover()
    assert rep["total_sites"] == 2
    assert rep["critical_sites"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise LEO Satellite (Starlink) & 5G/LTE Cellular WAN Failover Security Audit" in md_leo(rep)
