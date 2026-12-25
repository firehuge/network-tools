"""Unit tests for v8.9.0 Firewall Suite (Cloud Egress FinOps, Healthcare IoMT, SaaS Tenant Lock, Reverse Proxy H2)."""
from app.p4.fw_cloud_network_egress_finops_waste_auditor import audit_cloud_egress_finops, render_markdown as md_fnop
from app.p4.fw_healthcare_iomt_medical_vlan_hipaa_auditor import audit_healthcare_iomt_vlan, render_markdown as md_iomt
from app.p4.fw_saas_tenant_restriction_ip_allowlist_auditor import audit_saas_tenant_restriction, render_markdown as md_saas
from app.p4.fw_reverse_proxy_ingress_smuggling_h2_auditor import audit_reverse_proxy_smuggling, render_markdown as md_rprx


def test_cloud_egress_finops_auditor():
    rep = audit_cloud_egress_finops()
    assert rep["total_accounts"] == 2
    assert rep["critical_accounts"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Cloud Network Egress & NAT FinOps Waste Audit" in md_fnop(rep)


def test_healthcare_iomt_vlan_auditor():
    rep = audit_healthcare_iomt_vlan()
    assert rep["total_zones"] == 2
    assert rep["critical_zones"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Healthcare IoMT & Medical Device VLAN Segmentation Audit" in md_iomt(rep)


def test_saas_tenant_restriction_auditor():
    rep = audit_saas_tenant_restriction()
    assert rep["total_apps"] == 2
    assert rep["critical_apps"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise SaaS Tenant-Restriction & Static-Egress IP Audit" in md_saas(rep)


def test_reverse_proxy_smuggling_h2_auditor():
    rep = audit_reverse_proxy_smuggling()
    assert rep["total_proxies"] == 2
    assert rep["critical_proxies"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Reverse Proxy HTTP Smuggling & HTTP/2 Rapid-Reset Audit" in md_rprx(rep)
