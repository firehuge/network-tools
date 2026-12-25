"""1,550-Server / 1,650-Combined FedRAMP, ISO 27001, BCP/COOP, CJIS/IRS1075, NERC CIP, CMMC & ZTMM tests (v2530)."""
import importlib
import os
import sqlite3
import tempfile
from fastapi.testclient import TestClient

NEW_KEYS = [
    "server_ops_fedramp_conmon_poam_sigchg_or_oscal",
    "server_ops_fedramp_conmon_scans_or_boundary",
    "server_ops_iso27001_isms_major_overdue_ncrs",
    "server_ops_bcp_coop_bia_rto_rpo_or_exercise",
    "server_ops_bcp_coop_altsite_succession_comms",
    "server_ops_cjis_irs1075_addendum_fips_or_fti",
    "server_ops_cyber_ir_dibnet_cert_media_or_dc3",
    "server_ops_dora_ict_tp_roi_art30_or_subchain",
    "server_ops_eu_ai_act_eudb_oversight_or_bias",
    "server_ops_sam_entitlement_overdeploy_or_audit",
    "server_ops_sam_subcap_pinning_or_shelfware",
    "server_ops_nerc_cip_bes_esp_psp_ira_or_patch",
    "server_ops_nerc_cip_bes_term_revok_or_tca",
    "server_ops_hipaa_baa_exec_ephi_crypto_or_rbac",
    "server_ops_hipaa_baa_ocr_breach_or_training",
    "server_ops_cmmc_sprs_score_poam_fips_or_esp",
    "server_ops_itar_ear_us_enclave_deemed_or_vsd",
    "server_ops_nispom_foci_fso_sf328_sva_or_dd254",
    "server_ops_nispom_foci_cv_enrollment_briefing",
    "server_ops_pci_cde_token_mfa_643_or_1161",
    "server_ops_pci_cde_asv_scan_or_seg_pentest",
    "server_ops_ssdf_eo14028_cisa_form_vex_or_kev",
    "server_ops_ztmm_dod_m2209_mfa_dns_or_edr",
    "server_ops_ztmm_dod_m2209_el_tier_or_fy27",
    "server_ops_1550p_1650_combined_compliance_cloud_govcon_rollup",
]
NEW_SLUGS = [k.replace("_", "-") + "-audit" for k in NEW_KEYS]


def test_v2530_server_posture_1550p_compliance_cloud_govcon():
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
                "INSERT INTO k_fedramp_conmon_packages (org_id, package_code, cso_name, overdue_high_poam_30d, overdue_moderate_poam_90d, unapproved_significant_changes, expired_deviation_requests, oscal_ssp_current, status, monthly_conmon_scans_submitted, overdue_high_poams, inventory_boundary_verified_pct) VALUES (1, 'FR-01', 'GovCloud CSO', 2, 3, 1, 1, 0, 'fail', 0, 2, 72.0)"
            )
            con.execute(
                "INSERT INTO k_iso27001_soc2_isms_programs (org_id, program_code, program_name, open_major_ncrs, overdue_ncrs, soa_approved_date) VALUES (1, 'ISO-01', 'Global ISMS', 2, 1, '')"
            )
            con.execute(
                "INSERT INTO k_bcp_coop_plans (org_id, plan_code, plan_name, bia_current, target_rto_hours, tested_rto_hours, target_rpo_hours, tested_rpo_hours, exercise_passed, alternate_site_ready, succession_order_defined, comms_tree_tested, vendor_sla_aligned) VALUES (1, 'BCP-01', 'Core Mission COOP', 0, 4.0, 12.0, 1.0, 4.0, 0, 0, 0, 0, 0)"
            )
            con.execute(
                "INSERT INTO k_cjis_irs1075_stateramp_enclaves (org_id, enclave_code, enclave_name, cjis_security_addendum_signed, cjis_fingerprint_cleared_pct, cjis_fips_140_encrypted, irs1075_handles_fti, irs1075_us_only_personnel, irs1075_cap_overdue_findings) VALUES (1, 'CJIS-01', 'Justice Enclave', 0, 80.0, 0, 1, 0, 2)"
            )
            con.execute(
                "INSERT INTO k_cyber_incident_reports (org_id, incident_code, title, regime, severity, status, cui_involved, detected_at, dibnet_medium_assurance_cert_valid, forensic_media_preserved_days, dc3_malware_submitted, subcontractor_flowdown_notified) VALUES (1, 'CIR-01', 'CUI Intrusion', 'DFARS_7012', 'high', 'OPEN', 1, '2026-12-20T00:00:00Z', 0, 15, 0, 0)"
            )
            con.execute(
                "INSERT INTO k_dora_ict_tp_arrangements (org_id, arrangement_code, entity_name, ict_provider_name, roi_complete, art30_contract_clauses_signed, subcontractor_chain_mapped, rto_hours, rto_target_hours) VALUES (1, 'DORA-01', 'EU Bank', 'Core Cloud ICT', 0, 0, 0, 16, 4)"
            )
            con.execute(
                "INSERT INTO k_eu_ai_act_systems (org_id, system_code, system_name, eu_db_registered, human_oversight_active, ai_literacy_trained_pct, open_bias_drift_alerts, transparency_notice_published) VALUES (1, 'EUAI-01', 'Credit Scorer', 0, 0, 62.0, 3, 0)"
            )
            con.execute(
                "INSERT INTO k_sam_license_entitlements (org_id, entitlement_code, vendor_name, entitled_units, deployed_units, vendor_audit_notice, copyleft_risk_flag, federal_esi_compliant, sbom_license_verified, virtualization_pinning_enforced, subcapacity_tool_reporting, shelfware_unused_pct) VALUES (1, 'SAM-01', 'DB Vendor', 100, 145, 1, 1, 0, 0, 0, 0, 42.0)"
            )
            con.execute(
                "INSERT INTO k_nerc_cip_bes_systems (org_id, system_code, system_name, esp_isolated, psp_badge_logged, ira_mfa_encrypted, overdue_patch_mitigations, unrevoked_term_access_count, unapproved_tca_media_events) VALUES (1, 'BES-01', 'Grid Control', 0, 0, 0, 4, 2, 1)"
            )
            con.execute(
                "INSERT INTO k_hipaa_baa_ephi_systems (org_id, workload_code, workload_name, baa_required, baa_executed, ephi_encrypted_at_rest, ephi_encrypted_in_transit, minimum_necessary_rbac, audit_log_retention_days, workforce_training_pct, overdue_ocr_breach_notices, open_ephi_incidents, status) VALUES (1, 'HIP-01', 'EHR Portal', 1, 0, 0, 0, 0, 365, 78.0, 1, 2, 'fail')"
            )
            con.execute(
                "INSERT INTO k_cmmc_sprs_enclaves (org_id, enclave_code, enclave_name, sprs_score, disallowed_poam_controls, fips_140_crypto_validated, esp_fedramp_mod_equiv, status) VALUES (1, 'CMMC-01', 'CUI Lab', 62, 3, 0, 0, 'fail')"
            )
            con.execute(
                "INSERT INTO k_itar_ear_export_programs (org_id, program_code, program_name, us_person_enclave_enforced, foreign_national_deemed_export_unauth, empowered_official_assigned, annual_training_pct, open_vsd_count) VALUES (1, 'ITAR-01', 'Avionics TDP', 0, 1, 0, 74, 2)"
            )
            con.execute(
                "INSERT INTO k_nispom_fcl_foci_facilities (org_id, cage_code, facility_name, fso_assigned, itpso_assigned, sf328_current, open_sva_findings, cv_enrollment_pct, dd254_flowdown_gaps, annual_briefing_pct) VALUES (1, '3DEF4', 'Cleared Lab', 0, 0, 0, 3, 72, 2, 80)"
            )
            con.execute(
                "INSERT INTO k_pci_v4_cde_enclaves (org_id, enclave_code, enclave_name, cde_scope_tier, business_unit, merchant_level, pan_tokenization_enforced, cde_mfa_all_access_enforced, script_integrity_643_enforced, tamper_alert_1161_enforced, asv_quarterly_scan_passed, asv_open_fail_findings, segmentation_pentest_pct) VALUES (1, 'CDE-01', 'Checkout CDE', 'tier1', 'Payments', 'L1', 0, 0, 0, 0, 0, 4, 60.0)"
            )
            con.execute(
                "INSERT INTO k_ssdf_eo14028_attestations (org_id, product_code, product_name, cisa_form_signed, vex_published, release_signed_crypto, open_cisa_kev_count, build_env_isolated) VALUES (1, 'EO14-01', 'Core Agent', 0, 0, 0, 2, 0)"
            )
            con.execute(
                "INSERT INTO k_ztmm_dod_m2209_programs (org_id, program_code, program_name, phishing_resistant_mfa_pct, encrypted_dns_tls13_enforced, omb_m2131_el_tier, dod_fy27_target_pct, edr_endpoint_pct) VALUES (1, 'M2209-01', 'DoD ZT Core', 65, 0, 'EL1', 55, 70)"
            )
            con.commit()
            con.close()

            rollup = grc.audit_enterprise_server_posture()
            assert rollup["summary"]["pillars_total"] == 1550
            assert rollup["summary"]["pillars_total"] + 100 == 1650
            assert len(rollup["pillars"]) == 1550
            by_key = {p["key"]: p for p in rollup["pillars"]}
            for k in NEW_KEYS:
                assert k in by_key, f"Missing pillar {k}"
                res = getattr(grc, f"audit_{k}")()
                assert len(res["findings"]) >= 1, f"Expected >=1 finding for {k}"
            assert len(grc.audit_server_ops_1550p_1650_combined_compliance_cloud_govcon_rollup()["findings"]) >= 5

            paths = {getattr(r, "path", "") for r in grc.router.routes}
            for s in NEW_SLUGS:
                assert f"/api/v1/compliance/{s}" in paths, f"Missing route /api/v1/compliance/{s}"
    finally:
        td.cleanup()
