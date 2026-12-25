"""Unit tests for v15.5.0 Milestone Firewall Mega-Suite (IAP/Teleport Bastionless SSH/RDP, DDI Infoblox/BlueCat Grid HA, CDN/Edge WAF Origin mTLS & Cache Guard, Full-PCAP Network Forensics)."""
from app.p4.fw_enterprise_zero_trust_identity_aware_proxy_iap_ssh_rdp_bastion_auditor import audit_ztna_iap_teleport_ssh_rdp, render_markdown as md_iap
from app.p4.fw_enterprise_dns_dhcp_ipam_ddi_infoblox_bluecat_ha_integrity_auditor import audit_ddi_infoblox_bluecat_grid_ha, render_markdown as md_ddi
from app.p4.fw_enterprise_cdn_edge_waf_origin_shield_mtls_cache_poisoning_auditor import audit_cdn_edge_waf_origin_mtls_cache, render_markdown as md_cdn
from app.p4.fw_enterprise_network_packet_capture_full_pcap_forensics_retention_auditor import audit_net_forensics_full_pcap_custody, render_markdown as md_pcap


def test_ztna_iap_teleport_ssh_rdp_auditor():
    rep = audit_ztna_iap_teleport_ssh_rdp()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Identity-Aware Proxy (IAP / Teleport / Cloudflare Access) Audit" in md_iap(rep)


def test_ddi_infoblox_bluecat_grid_ha_auditor():
    rep = audit_ddi_infoblox_bluecat_grid_ha()
    assert rep["total_grids"] == 2
    assert rep["critical_grids"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise DDI (Infoblox / BlueCat / EfficientIP) Grid HA & Split-Horizon Audit" in md_ddi(rep)


def test_cdn_edge_waf_origin_mtls_cache_auditor():
    rep = audit_cdn_edge_waf_origin_mtls_cache()
    assert rep["total_properties"] == 2
    assert rep["critical_properties"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise CDN & Edge WAF Origin mTLS & Cache-Poisoning Audit" in md_cdn(rep)


def test_net_forensics_full_pcap_custody_auditor():
    rep = audit_net_forensics_full_pcap_custody()
    assert rep["total_tiers"] == 2
    assert rep["critical_tiers"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Full-PCAP Network Forensics & Chain-of-Custody Audit" in md_pcap(rep)
