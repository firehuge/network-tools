"""Unit tests for Ed25519-Signed Milestone v14.0.0 Firewall Mega-Suite (NetSecOps GitOps/Batfish, NDR Optical TAP/JA4+, Cloud PrivateLink Data-Perimeter, Global Anycast/GSLB DR)."""
from app.p4.fw_enterprise_network_change_automation_gitops_batfish_precheck_auditor import audit_netops_gitops_batfish_change, render_markdown as md_netops
from app.p4.fw_enterprise_ndr_east_west_encrypted_traffic_ja4_tls_fingerprint_auditor import audit_ndr_tap_ja4_encrypted_c2, render_markdown as md_ndr
from app.p4.fw_enterprise_cloud_serverless_privatelink_vpc_endpoint_policy_auditor import audit_cloud_privatelink_endpoint_perimeter, render_markdown as md_pl
from app.p4.fw_enterprise_global_anycast_gslb_dns_failover_dr_resilience_auditor import audit_gslb_anycast_dns_dr_failover, render_markdown as md_gslb


def test_netops_gitops_batfish_change_auditor():
    rep = audit_netops_gitops_batfish_change()
    assert rep["total_pipelines"] == 2
    assert rep["critical_pipelines"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Firewall/Network GitOps Change Automation & Batfish Pre-Check Audit" in md_netops(rep)


def test_ndr_tap_ja4_encrypted_c2_auditor():
    rep = audit_ndr_tap_ja4_encrypted_c2()
    assert rep["total_zones"] == 2
    assert rep["critical_zones"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise NDR, Optical TAP Coverage & JA4/TLS-Fingerprint C2 Visibility Audit" in md_ndr(rep)


def test_cloud_privatelink_endpoint_perimeter_auditor():
    rep = audit_cloud_privatelink_endpoint_perimeter()
    assert rep["total_enclaves"] == 2
    assert rep["critical_enclaves"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Cloud PrivateLink / Private Endpoint Policy & Data-Perimeter Audit" in md_pl(rep)


def test_gslb_anycast_dns_dr_failover_auditor():
    rep = audit_gslb_anycast_dns_dr_failover()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Global Anycast / GSLB DNS Active-Active Failover & DR Audit" in md_gslb(rep)
