"""Unit tests for v11.5.0 Milestone Mega-Suite (API GW GraphQL/gRPC WAF, IPsec IKEv2 PFS, Edge Bot/AI-Scraper Shield, Campus L2 DAI/BPDU)."""
from app.p4.fw_enterprise_zero_trust_api_gateway_graphql_grpc_waf_auditor import audit_api_gateway_graphql_grpc, render_markdown as md_api
from app.p4.fw_enterprise_wan_ipsec_ikev2_crypto_profile_pfs_auditor import audit_ipsec_ikev2_crypto_pfs, render_markdown as md_ipsec
from app.p4.fw_enterprise_cloud_waf_bot_scrape_account_takeover_shield_auditor import audit_edge_bot_ai_scraper_shield, render_markdown as md_bot
from app.p4.fw_enterprise_campus_switch_dai_dhcp_snooping_bpdu_guard_auditor import audit_campus_l2_switch_hardening, render_markdown as md_l2


def test_api_gateway_graphql_grpc_auditor():
    rep = audit_api_gateway_graphql_grpc()
    assert rep["total_gateways"] == 2
    assert rep["critical_gateways"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise API Gateway, GraphQL Depth-Limit & gRPC Reflection Firewall Audit" in md_api(rep)


def test_ipsec_ikev2_crypto_pfs_auditor():
    rep = audit_ipsec_ikev2_crypto_pfs()
    assert rep["total_tunnels"] == 2
    assert rep["critical_tunnels"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Site-to-Site IPsec / IKEv2 Crypto Profile, PFS & DPD Audit" in md_ipsec(rep)


def test_edge_bot_ai_scraper_shield_auditor():
    rep = audit_edge_bot_ai_scraper_shield()
    assert rep["total_apps"] == 2
    assert rep["critical_apps"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Edge Bot Management, Credential-Stuffing & AI-Scraper Shield Audit" in md_bot(rep)


def test_campus_l2_switch_hardening_auditor():
    rep = audit_campus_l2_switch_hardening()
    assert rep["total_closets"] == 2
    assert rep["critical_closets"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Campus L2 Switch Hardening (DHCP Snooping, DAI & BPDU Guard) Audit" in md_l2(rep)
