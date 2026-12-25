"""Unit tests for v13.5.0 Milestone Firewall Mega-Suite (East-West Ransomware Killswitch, Cloud Egress FQDN/IMDSv2, Wi-Fi WPA3-Ent EAP-TLS/WIPS, Dual-Carrier WAN BFD)."""
from app.p4.fw_enterprise_network_segmentation_east_west_ransomware_killswitch_auditor import audit_ew_ransomware_killswitch, render_markdown as md_ew
from app.p4.fw_enterprise_cloud_egress_nat_gateway_fqdn_filtering_metadata_imds_auditor import audit_cloud_egress_fqdn_imds, render_markdown as md_ce
from app.p4.fw_enterprise_wifi6e_wpa3_enterprise_eap_tls_rogue_ap_wips_auditor import audit_wifi_wpa3_eaptls_wips, render_markdown as md_wf
from app.p4.fw_enterprise_wan_circuits_sla_bgp_bfd_subsecond_failover_resilience_auditor import audit_wan_dual_carrier_bfd_failover, render_markdown as md_wn


def test_ew_ransomware_killswitch_auditor():
    rep = audit_ew_ransomware_killswitch()
    assert rep["total_enclaves"] == 2
    assert rep["critical_enclaves"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise East-West Ransomware Containment & Lateral-Killswitch Audit" in md_ew(rep)


def test_cloud_egress_fqdn_imds_auditor():
    rep = audit_cloud_egress_fqdn_imds()
    assert rep["total_vpcs"] == 2
    assert rep["critical_vpcs"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Cloud Egress Firewall FQDN Filtering & IMDSv2 Guard Audit" in md_ce(rep)


def test_wifi_wpa3_eaptls_wips_auditor():
    rep = audit_wifi_wpa3_eaptls_wips()
    assert rep["total_profiles"] == 2
    assert rep["critical_profiles"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Wi-Fi 6E / WPA3-Enterprise EAP-TLS, PMF & WIPS Rogue-AP Audit" in md_wf(rep)


def test_wan_dual_carrier_bfd_failover_auditor():
    rep = audit_wan_dual_carrier_bfd_failover()
    assert rep["total_sites"] == 2
    assert rep["critical_sites"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Dual-Carrier WAN Diversity, BFD Sub-Second Failover & Symmetry Audit" in md_wn(rep)
