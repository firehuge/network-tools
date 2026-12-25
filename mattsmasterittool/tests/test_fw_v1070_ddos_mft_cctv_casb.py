"""Unit tests for v10.7.0 Firewall Suite (Anycast DDoS Scrubbing, MFT DMZ DLP, CCTV/Badge PoE VLAN, SaaS CASB Tenant Lock)."""
from app.p4.fw_enterprise_anycast_bgp_ddos_scrubbing_gre_tunnel_auditor import audit_anycast_ddos_scrubbing, render_markdown as md_ddos
from app.p4.fw_enterprise_managed_file_transfer_as2_sftp_dmz_dlp_auditor import audit_mft_dmz_dlp_gateway, render_markdown as md_mft
from app.p4.fw_enterprise_smart_building_iot_poe_cctv_vlan_isolation_auditor import audit_physical_security_cctv_vlan, render_markdown as md_cctv
from app.p4.fw_enterprise_saas_casb_tenant_restriction_proxy_header_auditor import audit_saas_casb_tenant_restrictions, render_markdown as md_casb


def test_anycast_ddos_scrubbing_auditor():
    rep = audit_anycast_ddos_scrubbing()
    assert rep["total_prefixes"] == 2
    assert rep["critical_prefixes"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Anycast BGP DDoS Scrubbing & GRE Clean-Pipe Return Audit" in md_ddos(rep)


def test_mft_dmz_dlp_gateway_auditor():
    rep = audit_mft_dmz_dlp_gateway()
    assert rep["total_gateways"] == 2
    assert rep["critical_gateways"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise MFT / AS2 / SFTP Gateway DMZ Proxy & Zero-Trust DLP Audit" in md_mft(rep)


def test_physical_security_cctv_vlan_auditor():
    rep = audit_physical_security_cctv_vlan()
    assert rep["total_zones"] == 2
    assert rep["critical_zones"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Physical Security (CCTV / Badge Access / PoE IoT) Network Audit" in md_cctv(rep)


def test_saas_casb_tenant_restrictions_auditor():
    rep = audit_saas_casb_tenant_restrictions()
    assert rep["total_policies"] == 2
    assert rep["critical_policies"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise SaaS CASB & HTTP Tenant-Restriction Header Enforcement Audit" in md_casb(rep)
