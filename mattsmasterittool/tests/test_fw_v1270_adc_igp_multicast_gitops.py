"""Unit tests for v12.7.0 Firewall Suite (ADC/LB HTTP Smuggling & mTLS, IGP OSPF/IS-IS Auth & Passive-Interface, Multicast PIM/IGMP RP Guard, Network GitOps/IaC Batfish Drift)."""
from app.p4.fw_enterprise_adc_load_balancer_waf_http_smuggling_ssl_offload_auditor import audit_adc_lb_smuggling_mtls, render_markdown as md_adc
from app.p4.fw_enterprise_igp_ospf_isis_routing_auth_passive_interface_auditor import audit_igp_ospf_isis_auth, render_markdown as md_igp
from app.p4.fw_enterprise_multicast_pim_igmp_snooping_rp_filter_security_auditor import audit_multicast_pim_igmp_rp, render_markdown as md_mcast
from app.p4.fw_enterprise_network_gitops_iac_ci_policy_drift_approval_auditor import audit_net_gitops_iac_drift, render_markdown as md_gitops


def test_adc_lb_smuggling_mtls_auditor():
    rep = audit_adc_lb_smuggling_mtls()
    assert rep["total_clusters"] == 2
    assert rep["critical_clusters"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise ADC / Load Balancer HTTP Request-Smuggling, SSL Offload & mTLS Audit" in md_adc(rep)


def test_igp_ospf_isis_auth_auditor():
    rep = audit_igp_ospf_isis_auth()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise IGP (OSPF / IS-IS) Routing Authentication & Passive-Interface Audit" in md_igp(rep)


def test_multicast_pim_igmp_rp_auditor():
    rep = audit_multicast_pim_igmp_rp()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Multicast (PIM-SM / IGMPv3 / MLDv2) Snooping & RP Security Audit" in md_mcast(rep)


def test_net_gitops_iac_drift_auditor():
    rep = audit_net_gitops_iac_drift()
    assert rep["total_pipelines"] == 2
    assert rep["critical_pipelines"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Network GitOps / IaC (Terraform / Ansible / Batfish) Pre-Flight & Drift Audit" in md_gitops(rep)
