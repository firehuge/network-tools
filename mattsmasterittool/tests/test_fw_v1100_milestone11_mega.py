"""Unit tests for v11.0.0 Milestone Mega-Suite (AI/LLM/MCP Egress FW, ZT Microsegmentation, Protective DNS DGA/NRD, Hybrid PKI OCSP/CRL)."""
from app.p4.fw_enterprise_ai_llm_mcp_agent_egress_firewall_auditor import audit_ai_llm_mcp_egress, render_markdown as md_ai
from app.p4.fw_enterprise_zero_trust_microsegmentation_host_ew_policy_auditor import audit_zt_microsegmentation_ew, render_markdown as md_ew
from app.p4.fw_enterprise_cloud_dns_firewall_dga_c2_beaconing_auditor import audit_protective_dns_firewall, render_markdown as md_pdns
from app.p4.fw_enterprise_hybrid_pki_ocsp_stapling_crl_reachability_auditor import audit_hybrid_pki_revocation_net, render_markdown as md_pki


def test_ai_llm_mcp_egress_auditor():
    rep = audit_ai_llm_mcp_egress()
    assert rep["total_zones"] == 2
    assert rep["critical_zones"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise AI / LLM / MCP Agent Egress Firewall & Prompt-Exfil Audit" in md_ai(rep)


def test_zt_microsegmentation_ew_auditor():
    rep = audit_zt_microsegmentation_ew()
    assert rep["total_ringfences"] == 2
    assert rep["critical_ringfences"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Zero-Trust East-West Host Microsegmentation Policy Audit" in md_ew(rep)


def test_protective_dns_firewall_auditor():
    rep = audit_protective_dns_firewall()
    assert rep["total_tiers"] == 2
    assert rep["critical_tiers"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Cloud & On-Prem Protective DNS Firewall (DGA / NRD / C2) Audit" in md_pdns(rep)


def test_hybrid_pki_revocation_net_auditor():
    rep = audit_hybrid_pki_revocation_net()
    assert rep["total_gateways"] == 2
    assert rep["critical_gateways"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Hybrid PKI Revocation (OCSP Stapling, CRL & Fail-Closed TLS) Audit" in md_pki(rep)
