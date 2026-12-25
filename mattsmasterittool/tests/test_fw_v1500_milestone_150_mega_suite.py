"""Unit tests for v15.0.0 Milestone Firewall Mega-Suite (Network DLP ICAP/TLS Exfil, DC Leaf-Spine Clos eBGP/BFD, Network HSM FIPS 140-3/KMIP, Campus L2 802.1X/DHCP Snooping/DAI)."""
from app.p4.fw_enterprise_network_dlp_icap_ssl_egress_exfiltration_prevention_auditor import audit_net_dlp_icap_tls_exfil, render_markdown as md_dlp
from app.p4.fw_enterprise_datacenter_leaf_spine_bgp_underlay_bfd_ecmp_resilience_auditor import audit_dc_leaf_spine_ebgp_bfd_ecmp, render_markdown as md_clos
from app.p4.fw_enterprise_hardware_hsm_network_fips140_3_kmip_tls_key_custody_auditor import audit_net_hsm_fips1403_kmip_custody, render_markdown as md_hsm
from app.p4.fw_enterprise_branch_lan_dot1x_mab_port_security_dhcp_snooping_dai_auditor import audit_campus_l2_dot1x_snooping_dai, render_markdown as md_l2


def test_net_dlp_icap_tls_exfil_auditor():
    rep = audit_net_dlp_icap_tls_exfil()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Network DLP (ICAP / Inline TLS / SMTP / Web Egress) Exfiltration Audit" in md_dlp(rep)


def test_dc_leaf_spine_ebgp_bfd_ecmp_auditor():
    rep = audit_dc_leaf_spine_ebgp_bfd_ecmp()
    assert rep["total_fabrics"] == 2
    assert rep["critical_fabrics"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise DC Leaf-Spine Clos Fabric (eBGP Underlay, BFD & ECMP) Resilience Audit" in md_clos(rep)


def test_net_hsm_fips1403_kmip_custody_auditor():
    rep = audit_net_hsm_fips1403_kmip_custody()
    assert rep["total_clusters"] == 2
    assert rep["critical_clusters"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Network HSM (Thales Luna / Entrust nShield / CloudHSM) & KMIP Audit" in md_hsm(rep)


def test_campus_l2_dot1x_snooping_dai_auditor():
    rep = audit_campus_l2_dot1x_snooping_dai()
    assert rep["total_sites"] == 2
    assert rep["critical_sites"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Campus Access-Switch L2 Hardening (802.1X, DHCP Snooping & DAI) Audit" in md_l2(rep)
