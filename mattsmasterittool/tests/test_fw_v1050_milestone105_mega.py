"""Unit tests for v10.5.0 Milestone Firewall Mega-Suite (MPLS VRF, CDN Cache Poisoning, UC SIP SBC, Campus 802.1X NAC)."""
from app.p4.fw_enterprise_wan_mpls_vrf_route_leak_isolation_auditor import audit_mpls_vrf_isolation, render_markdown as md_mpls
from app.p4.fw_cloud_cdn_waf_cache_poisoning_origin_shield_auditor import audit_cdn_cache_poisoning, render_markdown as md_cdn
from app.p4.fw_enterprise_voip_uc_sbc_tls_srtp_toll_fraud_auditor import audit_uc_sip_sbc_perimeter, render_markdown as md_sbc
from app.p4.fw_zero_trust_device_posture_nac_8021x_quarantine_auditor import audit_campus_8021x_nac, render_markdown as md_nac


def test_mpls_vrf_isolation_auditor():
    rep = audit_mpls_vrf_isolation()
    assert rep["total_edges"] == 2
    assert rep["critical_edges"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise MPLS / L3VPN VRF Route-Leak & Carrier-Edge Audit" in md_mpls(rep)


def test_cdn_cache_poisoning_auditor():
    rep = audit_cdn_cache_poisoning()
    assert rep["total_distributions"] == 2
    assert rep["critical_distributions"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# CDN Cache-Poisoning, Request-Smuggling & Origin-Shield Audit" in md_cdn(rep)


def test_uc_sip_sbc_perimeter_auditor():
    rep = audit_uc_sip_sbc_perimeter()
    assert rep["total_clusters"] == 2
    assert rep["critical_clusters"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise UC / SIP Trunk SBC TLS+SRTP & Toll-Fraud Audit" in md_sbc(rep)


def test_campus_8021x_nac_auditor():
    rep = audit_campus_8021x_nac()
    assert rep["total_sites"] == 2
    assert rep["critical_sites"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Campus 802.1X / EAP-TLS NAC & Dynamic Quarantine VLAN Audit" in md_nac(rep)
