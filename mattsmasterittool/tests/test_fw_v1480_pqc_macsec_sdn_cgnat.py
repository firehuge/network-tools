"""Unit tests for v14.8.0 Firewall Suite (PQC ML-KEM Hybrid VPN/TLS, MACsec 802.1AE DCI Dark-Fiber, SDN Controller ACI/NSX/DNAC, CGNAT Egress IP Reputation/PBA)."""
from app.p4.fw_enterprise_post_quantum_pqc_mlkem_hybrid_vpn_tls_readiness_auditor import audit_pqc_mlkem_hybrid_vpn_tls, render_markdown as md_pqc
from app.p4.fw_enterprise_macsec_ieee8021ae_dci_darkfiber_wire_speed_crypto_auditor import audit_macsec_8021ae_dci_darkfiber, render_markdown as md_macsec
from app.p4.fw_enterprise_sdn_controller_aci_nsx_dnac_apic_east_west_fabric_auditor import audit_sdn_aci_nsx_dnac_controlplane, render_markdown as md_sdn
from app.p4.fw_enterprise_cgnat_nat64_egress_ip_reputation_abuse_logging_auditor import audit_cgnat_egress_nat_reputation, render_markdown as md_cgnat


def test_pqc_mlkem_hybrid_vpn_tls_auditor():
    rep = audit_pqc_mlkem_hybrid_vpn_tls()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Post-Quantum (PQC) ML-KEM-768/1024 Hybrid TLS 1.3 & IKEv2 VPN Audit" in md_pqc(rep)


def test_macsec_8021ae_dci_darkfiber_auditor():
    rep = audit_macsec_8021ae_dci_darkfiber()
    assert rep["total_links"] == 2
    assert rep["critical_links"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise DCI & Campus MACsec (IEEE 802.1AE / GCM-AES-XPN-256) Crypto Audit" in md_macsec(rep)


def test_sdn_aci_nsx_dnac_controlplane_auditor():
    rep = audit_sdn_aci_nsx_dnac_controlplane()
    assert rep["total_clusters"] == 2
    assert rep["critical_clusters"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise SDN Controller (Cisco ACI APIC / VMware NSX-T / Catalyst Center) Audit" in md_sdn(rep)


def test_cgnat_egress_nat_reputation_auditor():
    rep = audit_cgnat_egress_nat_reputation()
    assert rep["total_pools"] == 2
    assert rep["critical_pools"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise CGNAT / Egress NAT-Pool IP Reputation, Port-Exhaustion & Attribution Audit" in md_cgnat(rep)
