"""Unit tests for v13.1.0 Firewall Suite (SASE/ZTNA Connector HA, Rulebase Hit-Count/Shadow Cleanup, PKI OCSP/CRL Fail-Closed, L2 DAI/DHCP Snooping/LLDP)."""
from app.p4.fw_enterprise_sase_sse_ztna_private_access_connector_ha_auditor import audit_sase_sse_ztna_connectors, render_markdown as md_sase
from app.p4.fw_enterprise_firewall_policy_rule_hitcount_shadow_unused_cleanup_auditor import audit_fw_rulebase_hitcount_shadow, render_markdown as md_rb
from app.p4.fw_enterprise_enterprise_pki_ocsp_stapling_crl_reachability_failclosed_auditor import audit_pki_ocsp_stapling_crl, render_markdown as md_ocsp
from app.p4.fw_enterprise_campus_datacenter_lldp_cdp_arp_spoofing_dai_dhcp_snooping_auditor import audit_l2_dai_dhcp_snooping_lldp, render_markdown as md_l2


def test_sase_sse_ztna_auditor():
    rep = audit_sase_sse_ztna_connectors()
    assert rep["total_segments"] == 2
    assert rep["critical_segments"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise SASE / SSE / ZTNA Private-Access Connector HA & Least-Privilege Audit" in md_sase(rep)


def test_fw_rulebase_hitcount_shadow_auditor():
    rep = audit_fw_rulebase_hitcount_shadow()
    assert rep["total_policy_groups"] == 2
    assert rep["critical_policy_groups"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Firewall Rulebase Hygiene, Zero-Hit Stale & Shadowed-Rule Cleanup Audit" in md_rb(rep)


def test_pki_ocsp_stapling_crl_auditor():
    rep = audit_pki_ocsp_stapling_crl()
    assert rep["total_endpoints"] == 2
    assert rep["critical_endpoints"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Edge TLS / PKI OCSP Stapling, CRL Reachability & Fail-Closed Audit" in md_ocsp(rep)


def test_l2_dai_dhcp_snooping_lldp_auditor():
    rep = audit_l2_dai_dhcp_snooping_lldp()
    assert rep["total_cohorts"] == 2
    assert rep["critical_cohorts"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Campus & DC Layer-2 DAI, DHCP Snooping, BPDU Guard & LLDP/CDP Audit" in md_l2(rep)
