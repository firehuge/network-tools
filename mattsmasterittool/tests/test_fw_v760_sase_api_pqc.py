"""Unit tests for SASE/SSE, API Gateway WAF OWASP & PQC Crypto-Agility Auditors."""
from __future__ import annotations

from app.p4.fw_api_gateway_waf_owasp_auditor import audit_api_gateway_waf, render_api_gateway_waf_markdown
from app.p4.fw_pqc_crypto_agility_inventory_auditor import audit_pqc_crypto_agility, render_pqc_crypto_agility_markdown
from app.p4.fw_sase_sse_casb_swg_auditor import audit_sase_sse_profiles, render_sase_sse_markdown


def test_sase_sse_flags_missing_ztna_and_split_tunnel():
    res = audit_sase_sse_profiles([
        {"name": "corp-sse", "swg_tls_inspection": False, "casb_sanctioned_app_control": False, "ztna_per_app_least_priv": False, "rbi_unclassified_web": False, "dlp_saas_upload_blocking": False, "split_tunnel_blocked": False},
    ])
    assert res["sase_ready"] is False
    assert res["missing_ztna_least_priv"] == 1
    assert "corp-sse" in render_sase_sse_markdown(res)


def test_api_gw_waf_flags_unauth_and_non_blocking():
    res = audit_api_gateway_waf([
        {"name": "billing-v2", "openapi_schema_enforced": False, "mtls_or_oauth2_required": False, "rate_limit_per_client": False, "bot_mitigation_active": False, "waf_blocking_mode": False, "shadow_api_discovery": False},
    ])
    assert res["owasp_api_ready"] is False
    assert res["waf_not_blocking"] == 1
    assert "billing-v2" in render_api_gateway_waf_markdown(res)


def test_pqc_crypto_agility_flags_missing_tls13_and_2048_rsa():
    res = audit_pqc_crypto_agility([
        {"name": "edge-lb-01", "tls13_enabled": False, "ml_kem_hybrid_supported": False, "ikev2_ppk_or_hybrid_ke": False, "rsa_key_bits": 2048, "cert_automation_acme": False, "cnsa20_roadmap_assigned": False},
    ])
    assert res["cnsa20_on_track"] is False
    assert res["missing_tls13"] == 1
    assert "edge-lb-01" in render_pqc_crypto_agility_markdown(res)
