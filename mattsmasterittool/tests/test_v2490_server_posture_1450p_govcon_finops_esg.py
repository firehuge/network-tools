"""1,450-Server / 1,550-Combined Insider-Threat, FOCI, DCAA, FinOps-FOCUS, ESG, C-SCRM & CIRCIA tests (v2490)."""
import importlib
import os
import sqlite3
import tempfile
from fastapi.testclient import TestClient

NEW_KEYS = [
    "server_ops_insider_threat_itso_ueba_or_dlp",
    "server_ops_insider_threat_exfil_or_preterm",
    "server_ops_export_foci_tcp_or_foreign_access",
    "server_ops_export_foci_cui_enclave_or_dibnet",
    "server_ops_dcaa_timekeeping_daily_or_prefill",
    "server_ops_dcaa_timekeeping_lcat_or_floor",
    "server_ops_finops_focus_budget_or_norm_gap",
    "server_ops_finops_focus_waste_or_anomaly",
    "server_ops_esg_csrd_pue_ewaste_or_scope3",
    "server_ops_cloud_exit_plan_open_format_gap",
    "server_ops_cloud_iam_root_mfa_or_static_keys",
    "server_ops_cloud_iam_wildcard_or_audit_trail",
    "server_ops_cscrm_hw_dist_ndaa_or_counterfeit",
    "server_ops_cscrm_hw_tamper_gidep_or_rot",
    "server_ops_iot_edge_default_creds_or_eol",
    "server_ops_iot_edge_signed_ota_vlan_or_8021x",
    "server_ops_cyber_insurance_warranties_gap",
    "server_ops_glba_nydfs500_mfa_npi_or_edr",
    "server_ops_glba_nydfs500_pam_sla_or_gaps",
    "server_ops_fda_21cfr11_esig_trail_or_shared",
    "server_ops_fda_21cfr11_alcoa_capa_or_chg",
    "server_ops_ferpa_coppa_dsa_vpc_or_ads_gap",
    "server_ops_ferpa_coppa_subproc_or_crypto",
    "server_ops_circia_tsa_ci_unreported_or_ot_seg",
    "server_ops_1450p_1550_combined_govcon_finops_esg_rollup",
]
NEW_SLUGS = [k.replace("_", "-") + "-audit" for k in NEW_KEYS]


def test_v2490_server_posture_1450p_govcon_finops_esg():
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
                "INSERT INTO k_insider_threat_program_units (org_id, unit_code, unit_name, itso_designated, uam_ueba_active, dlp_usb_egress_blocked, hr_preterm_soc_alerting, dual_person_integrity, open_exfil_alerts) VALUES (1, 'INSD-01', 'Cleared Eng', 0, 0, 0, 0, 0, 2)"
            )
            con.execute(
                "INSERT INTO k_export_foci_controls (org_id, contract_id, export_regime, tcp_in_place, unscreened_foreign_access, handles_cui_cdi, cui_enclave_fedramp_mod, dibnet_ready) VALUES (1, 101, 'ITAR', 0, 2, 1, 0, 0)"
            )
            con.execute(
                "INSERT INTO k_dcaa_timekeeping_audits (org_id, record_code, employee_code, labor_category, charge_type, pay_period, daily_entry_compliant, prefilled_or_future_entry, supervisor_approved, lcat_qualified, floor_check_passed, questioned_cost_usd) VALUES (1, 'DCAA-01', 'EMP-01', 'SR-ENG', 'direct', '2026-PP26', 0, 1, 0, 0, 0, 1250.0)"
            )
            con.execute(
                "INSERT INTO k_finops_focus_cloud_accounts (org_id, account_code, account_name, focus_v11_normalized, monthly_budget_usd, monthly_effective_spend_usd, tag_compliance_pct, idle_waste_usd, anomaly_alerts_enabled, open_unreconciled_anomalies) VALUES (1, 'FIN-01', 'Prod AWS', 0, 10000.0, 14500.0, 70.0, 1800.0, 0, 3)"
            )
            con.execute(
                "INSERT INTO k_esg_csrd_it_facilities (org_id, facility_code, facility_name, annual_pue, scope3_it_supply_tracked, ewaste_r2v3_certified) VALUES (1, 'ESG-01', 'DC East', 1.95, 0, 0)"
            )
            con.execute(
                "INSERT INTO k_cloud_exit_portability_plans (plan_code, workload_name, business_unit, provider_category, exit_plan_documented, data_export_open_format, contractual_transition_days, estimated_migration_days, status) VALUES ('EXIT-01', 'Core Billing', 'Finance', 'hyperscaler', 0, 0, 90, 180, 'active')"
            )
            con.execute(
                "INSERT INTO k_cloud_iam_federation_accounts (org_id, account_code, account_name, root_hw_mfa_no_keys, stale_static_keys_count, oidc_workload_federation, cross_acct_trust_scoped, wildcard_admin_policies_count, immutable_audit_trail) VALUES (1, 'CIAM-01', 'Prod Root', 0, 4, 0, 0, 3, 0)"
            )
            con.execute(
                "INSERT INTO k_cscrm_hardware_lots (org_id, lot_code, lot_name, hardware_category, business_unit, regime, authorized_distributor_verified, ndaa889_prohibited_oem_count, hw_rot_attestation_pct, tamper_seal_chain_verified, counterfeit_test_passed, gidep_open_alerts) VALUES (1, 'LOT-01', 'Edge Switches', 'network', 'Infra', 'nist_800_161', 0, 2, 70.0, 0, 0, 1)"
            )
            con.execute(
                "INSERT INTO k_iot_edge_device_fleets (org_id, fleet_code, fleet_name, status, default_creds_remaining, signed_firmware_ota_pct, isolated_vlan_pct, cert_8021x_mtls_pct, eol_unpatched_devices, egress_internet_blocked) VALUES (1, 'IOT-01', 'HVAC Controllers', 'active', 5, 60.0, 50.0, 40.0, 3, 0)"
            )
            con.execute(
                "INSERT INTO k_cyber_insurance_policies (policy_code, carrier_name, policy_tier, mfa_warranty_met, edr_warranty_met, immutable_backup_warranty_met, questionnaire_mismatch_count, status) VALUES ('INS-01', 'CyberGuard', 'primary', 0, 0, 0, 2, 'active')"
            )
            con.execute(
                "INSERT INTO k_glba_nydfs500_programs (org_id, program_code, entity_name, mfa_enforced_pct, npi_encrypted_at_rest_transit, edr_siem_active, pam_vault_active, incident_notify_sla_hours, extortion_notify_sla_hours, open_audit_gaps) VALUES (1, 'NYDFS-01', 'Metro Bank', 85.0, 0, 0, 0, 96, 48, 3)"
            )
            con.execute(
                "INSERT INTO k_fda_21cfr11_gxp_systems (org_id, system_code, system_name, audit_trail_tamper_evident, esig_two_component_enforced, shared_accounts_count, alcoa_plus_verified, overdue_capa_count, change_control_unapproved_count) VALUES (1, 'GXP-01', 'LIMS Core', 0, 0, 2, 0, 1, 2)"
            )
            con.execute(
                "INSERT INTO k_ferpa_coppa_edtech_dsas (org_id, dsa_code, vendor_platform_name, dsa_signed, handles_under_13_pii, verifiable_parental_consent_active, no_targeted_ads_clause, unapproved_subprocessors_count, encryption_at_rest_transit) VALUES (1, 'EDU-01', 'LearnHub', 0, 1, 0, 0, 2, 0)"
            )
            con.execute(
                "INSERT INTO k_circia_tsa_ci_entities (org_id, entity_code, entity_name, cisa_coordinator_designated, unreported_substantial_incidents, unreported_ransom_payments, ot_it_segmentation_verified) VALUES (1, 'CIR-01', 'Pipeline Ops', 0, 1, 1, 0)"
            )
            con.commit()
            con.close()

            rollup = grc.audit_enterprise_server_posture()
            assert rollup["summary"]["pillars_total"] == 1475
            assert rollup["summary"]["pillars_total"] + 100 == 1575
            assert len(rollup["pillars"]) == 1475
            pillar_map = {p["key"]: p for p in rollup["pillars"]}
            for k in NEW_KEYS:
                assert k in pillar_map, f"Missing pillar {k}"
                res = getattr(grc, f"audit_{k}")()
                assert len(res["findings"]) >= 1, f"Expected >=1 finding for {k}"

            assert len(grc.audit_server_ops_1450p_1550_combined_govcon_finops_esg_rollup()["findings"]) >= 5

            routes = {getattr(r, "path", "") for r in grc.router.routes}
            for slug in NEW_SLUGS:
                assert f"/api/v1/compliance/{slug}" in routes
    finally:
        td.cleanup()
