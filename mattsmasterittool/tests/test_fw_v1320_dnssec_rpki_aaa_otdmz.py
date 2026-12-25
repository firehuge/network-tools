"""Unit tests for v13.2.0 Firewall Suite (DNSSEC/RPZ/Dangling CNAME, BGP RPKI ROV/ROA, AAA TACACS+/RadSec/MFA, OT Purdue L3.5 IDMZ/Data-Diode)."""
from app.p4.fw_enterprise_dnssec_rpz_dangling_cname_subdomain_takeover_auditor import audit_dnssec_rpz_dangling_cname, render_markdown as md_dns
from app.p4.fw_enterprise_bgp_rpki_rov_irr_prefix_hijack_route_leak_auditor import audit_bgp_rpki_rov_route_leak, render_markdown as md_bgp
from app.p4.fw_enterprise_radius_tacacs_aaa_radsec_tls_network_admin_mfa_auditor import audit_aaa_tacacs_radsec_mfa, render_markdown as md_aaa
from app.p4.fw_enterprise_industrial_ot_purdue_level35_dmz_data_diode_jumpbox_auditor import audit_ot_purdue_l35_idmz_diode, render_markdown as md_ot


def test_dnssec_rpz_dangling_cname_auditor():
    rep = audit_dnssec_rpz_dangling_cname()
    assert rep["total_planes"] == 2
    assert rep["critical_planes"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise DNSSEC, RPZ Sinkholing & Dangling CNAME Subdomain-Takeover Audit" in md_dns(rep)


def test_bgp_rpki_rov_route_leak_auditor():
    rep = audit_bgp_rpki_rov_route_leak()
    assert rep["total_routers"] == 2
    assert rep["critical_routers"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Internet Edge BGP RPKI ROV, ROA Signing & Anti-Route-Leak Audit" in md_bgp(rep)


def test_aaa_tacacs_radsec_mfa_auditor():
    rep = audit_aaa_tacacs_radsec_mfa()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Network AAA (TACACS+ / RadSec TLS) & Firewall Admin MFA Audit" in md_aaa(rep)


def test_ot_purdue_l35_idmz_diode_auditor():
    rep = audit_ot_purdue_l35_idmz_diode()
    assert rep["total_sites"] == 2
    assert rep["critical_sites"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Industrial OT / ICS Purdue Level 3.5 IDMZ, Data-Diode & Jump-Host Audit" in md_ot(rep)
