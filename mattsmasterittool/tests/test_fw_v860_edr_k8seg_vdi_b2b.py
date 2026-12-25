"""Unit and API tests for v8.6.0+ Firewall Suite (EDR Containment, K8s Egress/IMDSv2, VDI/DaaS, B2B Vendor VPN)."""
from app.p4.fw_edr_xdr_network_containment_auditor import audit_edr_xdr_containment, render_markdown as md_edr
from app.p4.fw_cloud_k8s_egress_fqdn_cilium_auditor import audit_k8s_egress_fqdn, render_markdown as md_k8s
from app.p4.fw_vdi_daas_zero_trust_egress_auditor import audit_vdi_daas_egress, render_markdown as md_vdi
from app.p4.fw_third_party_vendor_b2b_extranet_vpn_auditor import audit_b2b_vendor_vpn, render_markdown as md_b2b


def test_edr_xdr_containment_auditor():
    rep = audit_edr_xdr_containment()
    assert rep["total_integrations"] == 2
    assert rep["critical_integrations"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# EDR/XDR-to-Firewall Network Containment Audit" in md_edr(rep)


def test_k8s_egress_fqdn_auditor():
    rep = audit_k8s_egress_fqdn()
    assert rep["total_clusters"] == 2
    assert rep["critical_clusters"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Kubernetes Egress FQDN & IMDSv2 Guard Audit" in md_k8s(rep)


def test_vdi_daas_zero_trust_egress_auditor():
    rep = audit_vdi_daas_egress()
    assert rep["total_pools"] == 2
    assert rep["critical_pools"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# VDI/DaaS Zero-Trust Perimeter & Egress DLP Audit" in md_vdi(rep)


def test_b2b_vendor_extranet_vpn_auditor():
    rep = audit_b2b_vendor_vpn()
    assert rep["total_tunnels"] == 2
    assert rep["critical_tunnels"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Third-Party Vendor B2B Extranet & Partner VPN Audit" in md_b2b(rep)
