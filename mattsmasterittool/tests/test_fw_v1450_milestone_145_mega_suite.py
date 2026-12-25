"""Unit tests for v14.5.0 Milestone Firewall Mega-Suite (PCI DSS v4.0 CDE Segmentation, Wi-Fi 6E/7 WPA3-Ent/WIPS, East-West Ransomware Lateral Containment/Canary, Authoritative DNS/DNSSEC/CAA/Takeover)."""
from app.p4.fw_enterprise_network_segmentation_pci_dss_v4_cde_scope_reduction_auditor import audit_pci_dss_v4_cde_segmentation, render_markdown as md_pci
from app.p4.fw_enterprise_campus_wifi_6e_7_wpa3_enterprise_owe_rogue_ap_wips_auditor import audit_wifi6e_wpa3_ent_owe_rogue_wips, render_markdown as md_wifi
from app.p4.fw_enterprise_network_east_west_ransomware_lateral_movement_canary_auditor import audit_ransomware_lateral_containment_canary, render_markdown as md_ransom
from app.p4.fw_enterprise_dns_authoritative_dnssec_caa_dangling_cname_takeover_auditor import audit_dns_auth_dnssec_caa_takeover, render_markdown as md_dns


def test_pci_dss_v4_cde_segmentation_auditor():
    rep = audit_pci_dss_v4_cde_segmentation()
    assert rep["total_enclaves"] == 2
    assert rep["critical_enclaves"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise PCI DSS v4.0 CDE Firewall Segmentation & Scope-Reduction Audit" in md_pci(rep)


def test_wifi6e_wpa3_ent_owe_rogue_wips_auditor():
    rep = audit_wifi6e_wpa3_ent_owe_rogue_wips()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Campus Wi-Fi 6E/7 WPA3-Enterprise, OWE Guest & Rogue-AP WIPS Audit" in md_wifi(rep)


def test_ransomware_lateral_containment_canary_auditor():
    rep = audit_ransomware_lateral_containment_canary()
    assert rep["total_segments"] == 2
    assert rep["critical_segments"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise East-West Ransomware Lateral-Movement Containment & Canary Audit" in md_ransom(rep)


def test_dns_auth_dnssec_caa_takeover_auditor():
    rep = audit_dns_auth_dnssec_caa_takeover()
    assert rep["total_zones"] == 2
    assert rep["critical_zones"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Authoritative DNS, DNSSEC, CAA & Dangling-CNAME Takeover Audit" in md_dns(rep)
