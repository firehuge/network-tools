"""Unit tests for v13.7.0 Firewall Suite (AD SMB/LDAPS/NTLM Protocols, K8s CNI NetworkPolicy/Ingress, DDI DHCP/IPAM Failover, B2B Partner Extranet VPN)."""
from app.p4.fw_enterprise_ad_ldaps_smb_signing_ntlmv1_network_protocol_auditor import audit_ad_smb_ldaps_ntlm_protocols, render_markdown as md_ad
from app.p4.fw_enterprise_kubernetes_ingress_egress_networkpolicy_cni_cilium_auditor import audit_k8s_cni_networkpolicy_ingress, render_markdown as md_k8s
from app.p4.fw_enterprise_network_dhcp_ipam_dns_ddi_rogue_lease_exhaustion_auditor import audit_ddi_dhcp_ipam_failover, render_markdown as md_ddi
from app.p4.fw_enterprise_third_party_b2b_extranet_partner_vpn_nat_isolation_auditor import audit_b2b_partner_extranet_vpn, render_markdown as md_b2b


def test_ad_smb_ldaps_ntlm_protocols_auditor():
    rep = audit_ad_smb_ldaps_ntlm_protocols()
    assert rep["total_segments"] == 2
    assert rep["critical_segments"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Internal Network SMB Signing, LDAPS & NTLMv1/LLMNR Protocol Audit" in md_ad(rep)


def test_k8s_cni_networkpolicy_ingress_auditor():
    rep = audit_k8s_cni_networkpolicy_ingress()
    assert rep["total_clusters"] == 2
    assert rep["critical_clusters"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Kubernetes CNI (Cilium / Calico) NetworkPolicy & Ingress Audit" in md_k8s(rep)


def test_ddi_dhcp_ipam_failover_auditor():
    rep = audit_ddi_dhcp_ipam_failover()
    assert rep["total_clusters"] == 2
    assert rep["critical_clusters"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise DDI (DHCP / DNS / IPAM) Scope Exhaustion, Failover HA & Rogue-Lease Audit" in md_ddi(rep)


def test_b2b_partner_extranet_vpn_auditor():
    rep = audit_b2b_partner_extranet_vpn()
    assert rep["total_gateways"] == 2
    assert rep["critical_gateways"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise B2B / Third-Party Partner Extranet VPN & Double-NAT Isolation Audit" in md_b2b(rep)
