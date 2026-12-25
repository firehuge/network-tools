"""1,475-Server / 1,575-Combined M&A, Legal-Hold, NARA/FOIA, CAS/ICS, GenAI-LLM & Cloud-CSPM tests (v2500)."""
import importlib
import os
import sqlite3
import tempfile
from fastapi.testclient import TestClient

NEW_KEYS = [
    "server_ops_ma_diligence_ad_soc_or_breach",
    "server_ops_ma_diligence_oss_or_novation",
    "server_ops_legal_hold_worm_autodel_or_spoliation",
    "server_ops_legal_hold_custodian_or_chat_arch",
    "server_ops_nara_foia_worm_retent_or_overdue",
    "server_ops_labor_roster_sca_wage_or_fringe",
    "server_ops_labor_roster_clearance_mismatch",
    "server_ops_ip_rights_7017_marking_or_oss",
    "server_ops_gfp_property_iuid_or_ltdd_gap",
    "server_ops_gsa_prc_iff_past_due_or_discount",
    "server_ops_cas_ics_unallowable_or_exec_cap",
    "server_ops_ethics_sam_exclusion_or_hotline",
    "server_ops_ethics_anti_kickback_or_byrd",
    "server_ops_iam_jml_orphans_sod_or_leaver_sla",
    "server_ops_iam_jml_breakglass_or_svc_owner",
    "server_ops_genai_llm_zdr_dlp_or_rag_acl",
    "server_ops_genai_llm_shadow_hitl_or_guardrail",
    "server_ops_dr_failover_airgap_rto_or_rpo",
    "server_ops_dr_failover_key_escrow_or_geo",
    "server_ops_cloud_cspm_public_bucket_or_sg",
    "server_ops_cloud_cspm_audit_log_or_iac_drift",
    "server_ops_iso22301_bcms_rto_rpo_or_backup",
    "server_ops_iso22301_bcms_alt_site_comms_capa",
    "server_ops_nara_foia_metadata_or_hold_override",
    "server_ops_1475p_1575_combined_legal_hr_cyber_rollup",
]
NEW_SLUGS = [k.replace("_", "-") + "-audit" for k in NEW_KEYS]


def test_v2500_server_posture_1475p_legal_hr_cyber():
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
                "INSERT INTO k_ma_cyber_diligence_targets (org_id, deal_code, target_entity_name, ad_forest_trust_isolated, day1_soc_telemetry_ready, oss_copyleft_cleanroom_passed, undisclosed_breach_indicators, far_novation_cui_cleared) VALUES (1, 'DEAL-01', 'TargetOps LLC', 0, 0, 0, 2, 0)"
            )
            con.execute(
                "INSERT INTO k_legal_hold_matters (org_id, matter_code, matter_name, custodian_count, acknowledged_custodians, auto_delete_suspended, worm_immutable_lock_enabled, ephemeral_chat_archived, spoliation_alerts_open) VALUES (1, 'LH-01', 'Contract Dispute', 10, 6, 0, 0, 0, 1)"
            )
            con.execute(
                "INSERT INTO k_nara_foia_record_schedules (schedule_code, repository_name, business_unit, regime_type, worm_immutable_enabled, retention_years, required_retention_years, metadata_schema_compliant, legal_hold_override_verified, overdue_disposition_items, overdue_foia_dsr_requests, status) VALUES ('NARA-01', 'Archive Vault', 'Legal', 'nara_m19_21', 0, 3, 7, 0, 0, 4, 2, 'active')"
            )
            con.execute(
                "INSERT INTO k_labor_clearance_roster (org_id, contract_id, lcat_name, role_label, is_key_personnel, required_clearance, held_clearance, sca_applicable, wd_min_hourly_rate, actual_hourly_rate, wd_min_hw_fringe, actual_hw_fringe) VALUES (1, 101, 'SYS-ENG', 'Lead Eng', 1, 'TS/SCI', 'Secret', 1, 45.0, 40.0, 5.10, 4.00)"
            )
            con.execute(
                "INSERT INTO k_ip_data_rights (org_id, contract_id, asset_name, preaward_7017_filed, marking_legend_verified, copyleft_oss_conflict) VALUES (1, 101, 'Telemetry Engine', 0, 0, 1)"
            )
            con.execute(
                "INSERT INTO k_gfp_property (org_id, property_tag, description, iuid, custodian, ltdd_status) VALUES (1, 'GFP-TAG-01', 'Field Analyzer', '', '', 'open')"
            )
            con.execute(
                "INSERT INTO k_gsa_prc_pricing_schedules (schedule_code, schedule_name, business_unit, vehicle_type, gsa_net_discount_pct, max_commercial_discount_pct, iff_days_past_due, gsa_advantage_catalog_synced, status) VALUES ('MAS-01', 'IT Hardware MAS', 'FedSales', 'GSA_MAS', 15.0, 22.0, 12, 0, 'active')"
            )
            con.execute(
                "INSERT INTO k_cas_ics_filings (org_id, fiscal_year, segment_name, unallowable_segregated, exec_comp_cap_breach, cas_noncompliance_open) VALUES (1, 2026, 'Defense Ops', 0, 1, 1)"
            )
            con.execute(
                "INSERT INTO k_ethics_compliance_controls (org_id, business_unit, code_of_ethics_current, training_assigned_count, training_completed_count, hotline_verified, sam_active_exclusions, anti_kickback_certified, byrd_lobbying_certified, overpayment_unrefunded_dollars) VALUES (1, 'FedDiv', 0, 50, 38, 0, 1, 0, 0, 500.0)"
            )
            con.execute(
                "INSERT INTO k_iam_jml_access_reviews (org_id, system_code, system_name, leaver_deprovision_sla_hours, orphaned_active_accounts, sod_toxic_conflicts_open, breakglass_accounts_vaulted, service_accounts_owned_pct) VALUES (1, 'JML-01', 'Core AD', 72, 4, 2, 0, 75.0)"
            )
            con.execute(
                "INSERT INTO k_genai_llm_deployments (org_id, deployment_code, deployment_name, deployment_tier, business_unit, regime, zero_data_retention_enforced, dlp_egress_redaction_enabled, rag_acl_enforced, hitl_approval_for_high_risk, model_card_signed, unapproved_shadow_endpoints) VALUES (1, 'LLM-01', 'Support Copilot', 'prod', 'Support', 'nist_ai_rmf', 0, 0, 0, 0, 0, 2)"
            )
            con.execute(
                "INSERT INTO k_dr_failover_rto_rpo_tiers (org_id, tier_code, tier_name, immutable_airgap_vault, target_rto_minutes, actual_rto_minutes, target_rpo_minutes, actual_rpo_minutes, key_escrow_tested, geo_separated_replica, open_drill_deficiencies) VALUES (1, 'DR-T0', 'Tier-0 Core', 0, 30, 95, 15, 45, 0, 0, 3)"
            )
            con.execute(
                "INSERT INTO k_cloud_cspm_accounts (org_id, account_code, account_name, status, imdsv2_enforced_pct, public_storage_buckets, open_admin_security_groups, immutable_audit_log_enabled, iac_drift_resources_count, mandatory_tag_compliance_pct) VALUES (1, 'CSPM-01', 'Prod Cloud', 'active', 70.0, 2, 3, 0, 12, 65.0)"
            )
            con.execute(
                "INSERT INTO k_iso22301_bcms_services (org_id, service_code, service_name, target_rto_hours, actual_rto_hours, target_rpo_hours, actual_rpo_hours, immutable_backup_verified, alternate_site_ready, crisis_comms_tested, open_capa_count) VALUES (1, 'BCMS-01', 'Order Fulfill', 4.0, 10.0, 1.0, 3.0, 0, 0, 0, 2)"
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

            assert len(grc.audit_server_ops_1475p_1575_combined_legal_hr_cyber_rollup()["findings"]) >= 5

            routes = {getattr(r, "path", "") for r in grc.router.routes}
            for slug in NEW_SLUGS:
                assert f"/api/v1/compliance/{slug}" in routes
    finally:
        td.cleanup()
