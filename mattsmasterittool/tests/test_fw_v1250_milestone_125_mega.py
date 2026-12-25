"""Unit tests for v12.5.0 Milestone Firewall Mega-Suite (ZT Microseg, NPB/TAP/NDR Visibility, IPv6 Dual-Stack RA-Guard Parity, LEO Satellite & 5G WAN Failover)."""
from app.p4.fw_enterprise_zero_trust_microsegmentation_host_firewall_policy_auditor import audit_zt_microseg_host_fw, render_markdown as md_ms
from app.p4.fw_enterprise_network_packet_broker_tap_ndr_visibility_coverage_auditor import audit_npb_tap_ndr_visibility, render_markdown as md_npb
from app.p4.fw_enterprise_ipv6_dualstack_ra_guard_ndp_firewall_parity_auditor import audit_ipv6_dualstack_raguard_parity, render_markdown as md_v6
from app.p4.fw_enterprise_satellite_starlink_cellular_5g_wan_failover_security_auditor import audit_leo_5g_wan_failover, render_markdown as md_leo


def test_zt_microseg_host_fw_auditor():
    rep = audit_zt_microseg_host_fw()
    assert rep["total_enclaves"] == 2
    assert rep["critical_enclaves"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Zero-Trust Host Microsegmentation & Workload Firewall Policy Audit" in md_ms(rep)


def test_npb_tap_ndr_visibility_auditor():
    rep = audit_npb_tap_ndr_visibility()
    assert rep["total_fabrics"] == 2
    assert rep["critical_fabrics"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Network Packet Broker (NPB), Optical TAP & NDR Visibility Audit" in md_npb(rep)


def test_ipv6_dualstack_raguard_parity_auditor():
    rep = audit_ipv6_dualstack_raguard_parity()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise IPv6 Dual-Stack Firewall Policy Parity, RA-Guard & NDP Security Audit" in md_v6(rep)


def test_leo_5g_wan_failover_auditor():
    rep = audit_leo_5g_wan_failover()
    assert rep["total_sites"] == 2
    assert rep["critical_sites"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Satellite (LEO/Starlink) & Private 5G/LTE WAN Failover Security Audit" in md_leo(rep)
