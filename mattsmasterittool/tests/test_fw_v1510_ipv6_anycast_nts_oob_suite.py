"""Unit tests for v15.1.0 Firewall Suite (IPv6 Dual-Stack RA Guard Parity, Anycast DDoS Scrubbing GRE/PNI, Authenticated Network Time NTS RFC 8915, OOB Console 5G Bastion)."""
from app.p4.fw_enterprise_ipv6_dualstack_ndp_ra_guard_dhcpv6_parity_auditor import audit_ipv6_dualstack_ra_guard_parity, render_markdown as md_ipv6
from app.p4.fw_enterprise_anycast_edge_bgp_scrubbing_gre_direct_connect_ddos_auditor import audit_anycast_ddos_scrubbing_gre_pni, render_markdown as md_ddos
from app.p4.fw_enterprise_network_time_ntp_stratum1_nts_chrony_authenticated_sync_auditor import audit_net_time_nts_rfc8915_stratum1, render_markdown as md_nts
from app.p4.fw_enterprise_out_of_band_oob_cellular_console_bastion_breakglass_auditor import audit_oob_console_opengear_5g_bastion, render_markdown as md_oob


def test_ipv6_dualstack_ra_guard_parity_auditor():
    rep = audit_ipv6_dualstack_ra_guard_parity()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise IPv6 Dual-Stack Firewall Parity, RA Guard & DHCPv6 Guard Audit" in md_ipv6(rep)


def test_anycast_ddos_scrubbing_gre_pni_auditor():
    rep = audit_anycast_ddos_scrubbing_gre_pni()
    assert rep["total_edges"] == 2
    assert rep["critical_edges"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Anycast Edge DDoS Scrubbing & GRE/PNI Return-Tunnel Audit" in md_ddos(rep)


def test_net_time_nts_rfc8915_stratum1_auditor():
    rep = audit_net_time_nts_rfc8915_stratum1()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Authenticated Network Time Sync (NTS RFC 8915 / Stratum-1) Audit" in md_nts(rep)


def test_oob_console_opengear_5g_bastion_auditor():
    rep = audit_oob_console_opengear_5g_bastion()
    assert rep["total_sites"] == 2
    assert rep["critical_sites"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Out-of-Band (OOB) Console Server & 5G/LTE Failover Bastion Audit" in md_oob(rep)
