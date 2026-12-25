"""Unit tests for v9.8.0 Firewall Suite (SSH CA Bastion, Smart-Building BMS, ICAP/DLP Proxy, Cloud NAT IP Rep)."""
from app.p4.fw_ssh_certificate_ca_bastion_portfwd_auditor import audit_ssh_ca_bastion_perimeter, render_markdown as md_ssh
from app.p4.fw_building_bms_bacnet_hvac_badge_vlan_auditor import audit_bms_hvac_badge_vlan, render_markdown as md_bms
from app.p4.fw_icap_dlp_web_proxy_file_inspection_auditor import audit_icap_dlp_web_proxy, render_markdown as md_icap
from app.p4.fw_cloud_nat_egress_static_ip_reputation_auditor import audit_cloud_nat_ip_reputation, render_markdown as md_nat


def test_ssh_ca_bastion_perimeter_auditor():
    rep = audit_ssh_ca_bastion_perimeter()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# SSH Certificate Authority & Bastion Perimeter Audit" in md_ssh(rep)


def test_bms_hvac_badge_vlan_auditor():
    rep = audit_bms_hvac_badge_vlan()
    assert rep["total_facilities"] == 2
    assert rep["critical_facilities"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Smart Building BMS (BACnet/IP, HVAC & Badge) VLAN Isolation Audit" in md_bms(rep)


def test_icap_dlp_web_proxy_auditor():
    rep = audit_icap_dlp_web_proxy()
    assert rep["total_clusters"] == 2
    assert rep["critical_clusters"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise ICAP / DLP Web Proxy & Egress File-Inspection Audit" in md_icap(rep)


def test_cloud_nat_ip_reputation_auditor():
    rep = audit_cloud_nat_ip_reputation()
    assert rep["total_pools"] == 2
    assert rep["critical_pools"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Cloud NAT Gateway Egress & Static IP Reputation Audit" in md_nat(rep)
