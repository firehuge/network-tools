"""Unit tests for v10.3.0 Firewall Suite (BMC/iDRAC OOB, K8s Ingress/Gateway API, Backup Anti-Ransomware, Public DNS CAA/MTA-STS)."""
from app.p4.fw_enterprise_bmc_idrac_ilo_ipmi_oob_hardening_auditor import audit_bmc_oob_hardening, render_markdown as md_bmc
from app.p4.fw_cloud_kubernetes_ingress_gateway_api_mtls_auditor import audit_k8s_ingress_gateway, render_markdown as md_k8s
from app.p4.fw_enterprise_nfs_smb_nas_backup_ransomware_vlan_auditor import audit_backup_ransomware_isolation, render_markdown as md_bkp
from app.p4.fw_public_dns_caa_bimi_mta_sts_tls_rpt_perimeter_auditor import audit_public_dns_trust_perimeter, render_markdown as md_dns


def test_bmc_oob_hardening_auditor():
    rep = audit_bmc_oob_hardening()
    assert rep["total_zones"] == 2
    assert rep["critical_zones"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Out-of-Band Server BMC / iDRAC / iLO / IPMI Network Hardening Audit" in md_bmc(rep)


def test_k8s_ingress_gateway_auditor():
    rep = audit_k8s_ingress_gateway()
    assert rep["total_gateways"] == 2
    assert rep["critical_gateways"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Kubernetes Ingress / Gateway API External TLS, WAF & Rate-Limit Audit" in md_k8s(rep)


def test_backup_ransomware_isolation_auditor():
    rep = audit_backup_ransomware_isolation()
    assert rep["total_enclaves"] == 2
    assert rep["critical_enclaves"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise NAS & Backup Repository Anti-Ransomware Isolation Audit" in md_bkp(rep)


def test_public_dns_trust_perimeter_auditor():
    rep = audit_public_dns_trust_perimeter()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Public Domain Trust Perimeter (CAA, MTA-STS, TLS-RPT & Takeover) Audit" in md_dns(rep)
