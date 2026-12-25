"""1,425-Server / 1,525-Combined Sector Compliance, Privacy, DORA, AI-Act & NDAA-889 tests (v2480)."""
import importlib
import os
import sqlite3
import tempfile
from fastapi.testclient import TestClient

NEW_KEYS = [
    "server_ops_cmmc_cui_fips_or_ssp_gap",
    "server_ops_cmmc_cui_dfars72_or_poam180",
    "server_ops_hipaa_ephi_baa_or_crypto_gap",
    "server_ops_hipaa_ephi_rbac_retention_or_ocr",
    "server_ops_gdpr_cpra_dpia_scc_or_dpo_gap",
    "server_ops_gdpr_cpra_dsar_gpc_or_subproc",
    "server_ops_dora_ict_4h_sla_or_tlpt_gap",
    "server_ops_dora_ict_ctpp_exit_or_rto_drill",
    "server_ops_eu_ai_act_high_risk_oversight_db",
    "server_ops_eu_ai_act_literacy_or_transparency",
    "server_ops_ai_rmf_iso42001_shadow_or_optout",
    "server_ops_iso27001_soc2_major_or_overdue_ncr",
    "server_ops_nerc_cip_esp_psp_or_ira_mfa_gap",
    "server_ops_nerc_cip_patch_term_or_tca_gap",
    "server_ops_cjis_addendum_fips_or_fingerprint",
    "server_ops_irs1075_fti_cap_or_us_only_gap",
    "server_ops_db_security_tde_kms_or_tls_gap",
    "server_ops_db_security_shared_dba_or_nonprod",
    "server_ops_email_dmarc_reject_spf_or_dkim",
    "server_ops_email_mtasts_dane_or_phish_click",
    "server_ops_api_owasp_shadow_or_unauth_ep",
    "server_ops_api_owasp_mtls_waf_or_schema_gap",
    "server_ops_data_residency_crossborder_or_geo",
    "server_ops_ndaa889_fasc_prohibited_or_flowdown",
    "server_ops_1425p_1525_combined_sector_privacy_rollup",
]
NEW_SLUGS = [k.replace("_", "-") + "-audit" for k in NEW_KEYS]


def test_v2480_server_posture_1425p_compliance_privacy():
    td = tempfile.TemporaryDirectory()
    try:
        db = os.path.join(td.name, "t.db")
        os.environ["ITOPS_DB"] = db
        os.environ["DATA_DIR"] = td.name
        os.environ["ITOPS_P4"] = "1"
        os.environ["ITOPS_POLLER"] = "0"
        os.environ["ITOPS_SCANNER"] = "0"
        os.environ["ITOPS_RUNNER"] = "0"
        import app.db as db_mod
        import app.main as main_mod
        importlib.reload(db_mod)
        importlib.reload(main_mod)
        from app.p4 import grc

        with TestClient(main_mod.app):
            con = sqlite3.connect(db)
            con.execute(
                "INSERT INTO k_cmmc_cui_enclaves (org_id, enclave_code, enclave_name, cmmc_level, hosting_model, sprs_score, ssp_current, fips_140_crypto_validated, esp_fedramp_mod_equiv, dfars_7012_incident_72h_ready, poam_180d_overdue_items) VALUES (1, 'CUI-01', 'GovCloud Enclave', 'L2', 'gcc_high', 65, 0, 0, 0, 0, 2)"
            )
            con.execute(
                "INSERT INTO k_hipaa_baa_ephi_systems (org_id, workload_code, workload_name, baa_required, baa_executed, ephi_encrypted_at_rest, ephi_encrypted_in_transit, minimum_necessary_rbac, audit_log_retention_days, overdue_ocr_breach_notices, status) VALUES (1, 'EPHI-01', 'Claims Vault', 1, 0, 0, 0, 0, 365, 1, 'active')"
            )
            con.execute(
                "INSERT INTO k_gdpr_cpra_privacy_programs (org_id, program_code, system_name, dpo_appointed, dpia_required, dpia_completed, cross_border_transfer, scc_tia_valid, gpc_optout_honored, overdue_dsar_count, subprocessor_dpa_gaps) VALUES (1, 'PRV-01', 'EU Portal', 0, 1, 0, 1, 0, 0, 3, 2)"
            )
            con.execute(
                "INSERT INTO k_dora_ict_resilience_services (org_id, service_code, service_name, function_tier, business_unit, regime, incident_4h_notify_sla_ready, tlpt_tiber_completed, tlpt_open_critical_findings, ctpp_exit_strategy_tested, ctpp_concentration_risk_pct, rto_rpo_drill_passed) VALUES (1, 'DORA-01', 'Clearing Engine', 'critical', 'Payments', 'eu_dora', 0, 0, 2, 0, 72.0, 0)"
            )
            con.execute(
                "INSERT INTO k_eu_ai_act_systems (org_id, system_code, system_name, eu_db_registered, human_oversight_active, ai_literacy_trained_pct, open_bias_drift_alerts, transparency_notice_published) VALUES (1, 'EUAI-01', 'Hiring Ranker', 0, 0, 60.0, 3, 0)"
            )
            con.execute(
                "INSERT INTO k_ai_rmf_iso42001_systems (org_id, ai_system_code, system_name, shadow_ai_unapproved, cui_pii_training_optout, human_override_enabled, open_hallucination_incidents) VALUES (1, 'AIRMF-01', 'Shadow Copilot', 1, 0, 0, 2)"
            )
            con.execute(
                "INSERT INTO k_iso27001_soc2_isms_programs (org_id, program_code, program_name, soc2_opinion, open_major_ncrs, overdue_ncrs) VALUES (1, 'ISMS-01', 'Core ISMS', 'qualified', 1, 2)"
            )
            con.execute(
                "INSERT INTO k_nerc_cip_bes_systems (org_id, system_code, system_name, esp_isolated, psp_badge_logged, ira_mfa_encrypted, overdue_patch_mitigations, unrevoked_term_access_count, unapproved_tca_media_events) VALUES (1, 'BES-01', 'Substation SCADA', 0, 0, 0, 4, 2, 1)"
            )
            con.execute(
                "INSERT INTO k_cjis_irs1075_stateramp_enclaves (org_id, enclave_code, enclave_name, cjis_security_addendum_signed, cjis_fingerprint_cleared_pct, cjis_fips_140_encrypted, irs1075_handles_fti, irs1075_cap_overdue_findings, irs1075_us_only_personnel) VALUES (1, 'CJIS-01', 'State Tax & Law', 0, 85.0, 0, 1, 2, 0)"
            )
            con.execute(
                "INSERT INTO k_db_security_tde_clusters (org_id, db_code, db_name, tde_kms_enabled, tls_in_transit_enforced, dba_audit_to_siem, nonprod_anonymized, shared_dba_accounts, open_crit_db_patches, status) VALUES (1, 'DB-01', 'Ledger PG', 0, 0, 0, 0, 2, 3, 'active')"
            )
            con.execute(
                "INSERT INTO k_email_dmarc_phishing_domains (org_id, domain_code, domain_name, dmarc_policy, spf_hardfail_enforced, dkim_2048_rotated, mtasts_enforcing, phishing_sim_click_rate_pct, spoofed_lookalike_alerts_open, status) VALUES (1, 'MAIL-01', 'example.org', 'none', 0, 0, 0, 12.5, 2, 'active')"
            )
            con.execute(
                "INSERT INTO k_api_security_owasp_gateways (org_id, gateway_code, gateway_name, shadow_zombie_endpoints, unauthenticated_sensitive_endpoints, oauth2_mtls_enforced, rate_limit_waf_enforced, schema_validation_blocking, open_crit_high_api_findings, status) VALUES (1, 'APIGW-01', 'Edge API GW', 5, 2, 0, 0, 0, 4, 'active')"
            )
            con.execute(
                "INSERT INTO k_data_residency_sovereign_zones (org_id, zone_code, zone_name, status, unauthorized_crossborder_flows, backup_residency_parity_verified, geo_fencing_scp_enforced) VALUES (1, 'SOV-01', 'EU Sovereign Zone', 'active', 3, 0, 0)"
            )
            con.execute(
                "INSERT INTO k_ndaa_889_fasc_vendors (org_id, vendor_code, vendor_name, part_a_does_not_provide, part_b_does_not_use, fasc_order_screened, prohibited_oem_findings, subtier_flowdown_clause) VALUES (1, 'NDAA-01', 'CamSupply Co', 0, 0, 0, 2, 0)"
            )
            con.commit()
            con.close()

            rollup = grc.audit_enterprise_server_posture()
            assert rollup["summary"]["pillars_total"] == 1525
            assert rollup["summary"]["pillars_total"] + 100 == 1625
            assert len(rollup["pillars"]) == 1525
            pillar_map = {p["key"]: p for p in rollup["pillars"]}
            for k in NEW_KEYS:
                assert k in pillar_map, f"Missing pillar {k}"
                res = getattr(grc, f"audit_{k}")()
                assert len(res["findings"]) >= 1, f"Expected >=1 finding for {k}"

            assert len(grc.audit_server_ops_1425p_1525_combined_sector_privacy_rollup()["findings"]) >= 5

            routes = {getattr(r, "path", "") for r in grc.router.routes}
            for slug in NEW_SLUGS:
                assert f"/api/v1/compliance/{slug}" in routes
    finally:
        td.cleanup()
