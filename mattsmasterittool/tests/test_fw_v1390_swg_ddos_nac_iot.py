"""Unit tests for v13.9.0 Firewall Suite (SWG Forward Proxy/RBI, DDoS BGP Flowspec/Scrubbing, 802.1X NAC/EAP-TLS Posture Quarantine, IoT/Physical-Security Microsegmentation)."""
from app.p4.fw_enterprise_swg_forward_proxy_pac_url_cat_browser_isolation_auditor import audit_swg_forward_proxy_rbi, render_markdown as md_swg
from app.p4.fw_enterprise_ddos_bgp_flowspec_scrubbing_rtbh_volumetric_resilience_auditor import audit_ddos_bgp_flowspec_scrubbing, render_markdown as md_ddos
from app.p4.fw_enterprise_mdm_nac_8021x_eaptls_posture_quarantine_vlan_auditor import audit_nac_8021x_eaptls_posture, render_markdown as md_nac
from app.p4.fw_enterprise_iot_iiot_camera_printer_badge_microsegmentation_auditor import audit_iot_camera_badge_printer_microseg, render_markdown as md_iot


def test_swg_forward_proxy_rbi_auditor():
    rep = audit_swg_forward_proxy_rbi()
    assert rep["total_tenants"] == 2
    assert rep["critical_tenants"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise SWG Forward Proxy, PAC Integrity & Remote Browser Isolation Audit" in md_swg(rep)


def test_ddos_bgp_flowspec_scrubbing_auditor():
    rep = audit_ddos_bgp_flowspec_scrubbing()
    assert rep["total_perimeters"] == 2
    assert rep["critical_perimeters"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise DDoS Scrubbing Center, BGP Flowspec & Volumetric Resilience Audit" in md_ddos(rep)


def test_nac_8021x_eaptls_posture_auditor():
    rep = audit_nac_8021x_eaptls_posture()
    assert rep["total_sites"] == 2
    assert rep["critical_sites"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Wired/Wireless 802.1X NAC, EAP-TLS & Posture Quarantine Audit" in md_nac(rep)


def test_iot_camera_badge_printer_microseg_auditor():
    rep = audit_iot_camera_badge_printer_microseg()
    assert rep["total_enclaves"] == 2
    assert rep["critical_enclaves"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise IoT / Physical Security (Cameras, Badges, Printers) Microsegmentation Audit" in md_iot(rep)
