"""Unit tests for v14.4.0 Firewall Suite (IEEE 1588 PTP/GNSS/NTP-NTS, MPLS L3VPN VRF Route-Target Leak, Edge WAF Bot Mgmt/Cred-Stuffing, Network Config Backup Immutable DR)."""
from app.p4.fw_enterprise_network_timing_ptp_ieee1588_gps_spoofing_ntp_nts_auditor import audit_ptp_ieee1588_gnss_ntp_nts, render_markdown as md_ptp
from app.p4.fw_enterprise_mpls_l3vpn_vrf_route_target_leak_isolation_auditor import audit_mpls_l3vpn_vrf_isolation, render_markdown as md_mpls
from app.p4.fw_enterprise_bot_management_credential_stuffing_ja4_waf_edge_auditor import audit_waf_bot_mgmt_cred_stuffing, render_markdown as md_bot
from app.p4.fw_enterprise_network_config_backup_oxidized_rancid_immutable_dr_auditor import audit_net_config_backup_immutable_dr, render_markdown as md_cfg


def test_ptp_ieee1588_gnss_ntp_nts_auditor():
    rep = audit_ptp_ieee1588_gnss_ntp_nts()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise IEEE 1588 PTP, GNSS Anti-Spoofing & NTP NTS (RFC 8915) Audit" in md_ptp(rep)


def test_mpls_l3vpn_vrf_isolation_auditor():
    rep = audit_mpls_l3vpn_vrf_isolation()
    assert rep["total_backbones"] == 2
    assert rep["critical_backbones"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise MPLS L3VPN / Carrier VRF Route-Target Leak & Overlay Crypto Audit" in md_mpls(rep)


def test_waf_bot_mgmt_cred_stuffing_auditor():
    rep = audit_waf_bot_mgmt_cred_stuffing()
    assert rep["total_properties"] == 2
    assert rep["critical_properties"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Edge WAF Bot Management, Credential-Stuffing & Scraper Defense Audit" in md_bot(rep)


def test_net_config_backup_immutable_dr_auditor():
    rep = audit_net_config_backup_immutable_dr()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Network Config Backup (Oxidized / RANCID) Encrypted & Immutable DR Audit" in md_cfg(rep)
