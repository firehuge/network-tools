"""1,575-Server / 1,675-Combined SecOps, Privacy, ESG, Cyber Insurance, DORA, NIS2, SOX & ZTMM tests (v2540)."""
import importlib
import os
import shutil
import sqlite3
import tempfile
from fastapi.testclient import TestClient

NEW_KEYS = [
    "server_ops_iso27001_minor_ncr_or_surveillance_gap",
    "server_ops_privacy_sorn_baa_or_gdpr_ropa_gap",
    "server_ops_privacy_dsar_sla_or_auto_purge_gap",
    "server_ops_esg_scope3_pue_or_supplier_disclosure",
    "server_ops_cyber_ins_war_carveout_coi_or_notice",
    "server_ops_cyber_ins_mfa_edr_offline_eol_or_ir",
    "server_ops_fedramp_low_poam_or_3pao_tabletop_gap",
    "server_ops_sb_subcontract_goal_shortfall",
    "server_ops_sam_license_audit_clause_or_low_usage",
    "server_ops_cjis_irs1075_cap_stateramp_score_sla",
    "server_ops_nis2_mgmt_training_warn_or_sc_assess",
    "server_ops_dora_tlpt_exit_test_or_art19_sla",
    "server_ops_glba_nydfs_qi_board_or_ciso_cert",
    "server_ops_insider_itpso_cv_pam_dlp_or_training",
    "server_ops_cas_ds1_ics_unallowable_or_questioned",
    "server_ops_iso27001_scope_rtp_mgmt_or_annex_a",
    "server_ops_ma_novation_consent_or_collect_sla",
    "server_ops_sox_itgc_batch_walkthrough_or_evid",
    "server_ops_cyber_ir_malware_isolation_or_cisa",
    "server_ops_ferpa_coppa_del_breach_or_optout",
    "server_ops_sbom_crit_high_cve_or_slsa_level",
    "server_ops_nerc_cip_mgr_patch_pra_or_cip008",
    "server_ops_ztmm_mtls_unmanaged_or_pdp_enforce",
    "server_ops_endpoint_mdm_tpm2_cis_or_local_admin",
    "server_ops_1575p_1675_combined_secops_cloud_infra_govcon_rollup",
]


def test_v2540_server_posture_1575p_secops_cloud_infra_govcon():
    td = tempfile.mkdtemp(prefix="mmit_v2540_")
    try:
        os.environ["ITOPS_DB"] = os.path.join(td, "itops.db")
        os.environ["DATA_DIR"] = td
        os.environ["ITOPS_POLLER"] = "0"
        os.environ["ITOPS_SCANNER"] = "0"
        os.environ["ITOPS_RUNNER"] = "0"
        os.environ["ITOPS_P4"] = "1"
        import app.db as db_mod
        import app.main as main_mod
        importlib.reload(db_mod)
        importlib.reload(main_mod)
        from app.p4 import grc

        with TestClient(main_mod.app) as client:
            conn = sqlite3.connect(os.environ["ITOPS_DB"])
            try:
                conn.execute("INSERT INTO k_iso27001_soc2_isms_programs (program_code, program_name, open_minor_ncrs, last_internal_audit_date, last_mgmt_review_date) VALUES (?, ?, ?, ?, ?)", ('ISO-1551', 'Core ISMS', 2, '', ''))
                conn.execute("INSERT INTO k_privacy_data_systems (system_code, system_name, sorn_required, sorn_status, hipaa_baa_required, hipaa_baa_signed, gdpr_ropa_current) VALUES (?, ?, ?, ?, ?, ?, ?)", ('PRV-1552', 'HR Vault', 1, 'draft', 1, 0, 0))
                conn.execute("INSERT INTO k_privacy_data_systems (system_code, system_name, dsar_avg_days, dsar_sla_days, auto_purge_enabled) VALUES (?, ?, ?, ?, ?)", ('PRV-1553', 'CRM Archive', 45.0, 30, 0))
                conn.execute("INSERT INTO k_esg_sustainability_records (program_code, program_name, scope3_tracked, datacenter_pue, supplier_disclosure_pct) VALUES (?, ?, ?, ?, ?)", ('ESG-1554', 'Green Compute', 0, 1.85, 55.0))
                conn.execute("INSERT INTO k_cyber_insurance_policies (policy_code, carrier_name, policy_tier, war_exclusion_carveout_verified, far_52_228_5_coi_on_file, breach_notice_sla_hours) VALUES (?, ?, ?, ?, ?, ?)", ('INS-1555', 'Example Underwriter', 'primary', 0, 0, 96))
                conn.execute("INSERT INTO k_cyber_insurance_policies (policy_code, carrier_name, policy_tier, mfa_all_remote_priv_backups, edr_deployment_pct, immutable_offline_backups, eol_systems_isolated, ir_retainer_panel_approved) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", ('INS-1556', 'Example Excess', 'excess', 0, 82, 0, 0, 0))
                conn.execute("INSERT INTO k_fedramp_conmon_packages (package_code, cso_name, overdue_low_poam_180d, overdue_moderate_poams, overdue_low_poams, ir_tabletop_date) VALUES (?, ?, ?, ?, ?, ?)", ('FRP-1557', 'GovCloud Core', 3, 2, 4, ''))
                conn.execute("INSERT INTO k_sb_subcontracting_plans (org_id, contract_id, plan_type, total_subcontract_dollars, sb_goal_pct, sb_actual_dollars, sdb_goal_pct, sdb_actual_dollars) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (1, 1558, 'individual', 1000000.0, 30.0, 150000.0, 10.0, 40000.0))
                conn.execute("INSERT INTO k_sam_license_entitlements (entitlement_code, vendor_name, entitled_units, active_90d_units, audit_clause_notice_active) VALUES (?, ?, ?, ?, ?)", ('SAM-1559', 'Example Suite', 500, 120, 1))
                conn.execute("INSERT INTO k_cjis_irs1075_stateramp_enclaves (enclave_code, enclave_name, irs1075_cap_open_findings, stateramp_pmo_score, incident_sla_hours) VALUES (?, ?, ?, ?, ?)", ('CJS-1560', 'State Justice Node', 2, 68, 48))
                conn.execute("INSERT INTO k_nis2_ukcaf_entities (entity_code, entity_name, mgmt_body_trained_pct, early_warning_sla_hours, final_report_sla_days, supply_chain_assessed_pct) VALUES (?, ?, ?, ?, ?, ?)", ('NS2-1561', 'EU Essential Ops', 60.0, 36, 45, 70.0))
                conn.execute("INSERT INTO k_dora_ict_tp_arrangements (arrangement_code, entity_name, ict_provider_name, tlpt_required, last_tlpt_date, exit_strategy_tested_date, art19_incident_sla_hours) VALUES (?, ?, ?, ?, ?, ?, ?)", ('DOR-1562', 'EU FinOps Core', 'Example Cloud', 1, '', '', 48))
                conn.execute("INSERT INTO k_glba_nydfs500_programs (program_code, entity_name, qualified_individual_named, last_board_report_date, ciso_cert_status) VALUES (?, ?, ?, ?, ?)", ('GLB-1563', 'Example Financial', 0, '', 'pending'))
                conn.execute("INSERT INTO k_insider_threat_programs (program_code, unit_name, program_tier, itpso_appointed, pam_session_recorded_pct, dlp_high_alerts_open, dlp_triage_sla_hours, annual_itp_training_pct) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", ('ITP-1564', 'Cleared Ops', 'tier1', 0, 80.0, 3, 36.0, 78.0))
                conn.execute("INSERT INTO k_cas_ics_filings (org_id, fiscal_year, segment_name, ds1_status, ics_status, unallowable_flagged_dollars, questioned_costs_dollars) VALUES (?, ?, ?, ?, ?, ?, ?)", (1, 'FY26', 'Federal Segment A', 'deficient', 'overdue', 12500.0, 45000.0))
                conn.execute("INSERT INTO k_iso27001_isms_scopes (org_id, scope_code, scope_name, cert_body_stage, business_unit, standard_edition, risk_treatment_plan_approved, mgmt_review_completed, annex_a_implemented_pct) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'ISC-1566', 'SaaS Platform', 'stage2', 'Engineering', 'ISO27001:2022', 0, 0, 81.0))
                conn.execute("INSERT INTO k_ma_novation_legal_holds (matter_code, matter_name, co_consent_status, collection_sla_days, actual_collection_days) VALUES (?, ?, ?, ?, ?)", ('NOV-1567', 'Divestiture Hold', 'pending', 10, 18))
                conn.execute("INSERT INTO k_sox_itgc_systems (system_code, system_name, failed_batch_reconciliations, walkthrough_completed, evidence_population_complete) VALUES (?, ?, ?, ?, ?)", ('SOX-1568', 'ERP Ledger', 2, 0, 0))
                conn.execute("INSERT INTO k_cyber_incident_reports (org_id, incident_code, title, regime, severity, detected_at, malware_isolated, cisa_reported_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (1, 'CIR-1569', 'Endpoint Ransomware Probe', 'CIRCIA', 'high', '2026-12-25T10:00:00Z', 0, ''))
                conn.execute("INSERT INTO k_ferpa_coppa_edtech_dsas (dsa_code, vendor_platform_name, data_deletion_sla_days, breach_notify_sla_hours, directory_optout_enforced) VALUES (?, ?, ?, ?, ?)", ('FRP-1570', 'EduPortal Cloud', 60, 96, 0))
                conn.execute("INSERT INTO k_sbom_software_attestations (artifact_code, product_name, vendor_name, release_version, critical_cve_count, high_cve_count, slsa_provenance_level) VALUES (?, ?, ?, ?, ?, ?, ?)", ('SBM-1571', 'Edge Agent', 'Example Labs', '4.2.0', 1, 4, 1))
                conn.execute("INSERT INTO k_nerc_cip_bes_systems (system_code, system_name, cip_senior_manager_approved_date, last_patch_eval_date, last_pra_review_date, cip008_incident_report_hours) VALUES (?, ?, ?, ?, ?, ?)", ('NRC-1572', 'Substation SCADA', '', '', '', 48))
                conn.execute("INSERT INTO k_zero_trust_ztmm_domains (org_id, domain_code, domain_name, ztmm_pillar, maturity_stage, mtls_east_west_enforced, unmanaged_device_exceptions, pdp_policy_enforcement_pct) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (1, 'ZTM-1573', 'Service Mesh Core', 'networks', 'initial', 0, 4, 72.0))
                conn.execute("INSERT INTO k_endpoint_edr_mdm_fleets (org_id, fleet_code, fleet_name, mdm_enrolled_pct, tpm2_secure_boot_pct, cis_benchmark_pass_pct, local_admin_removed_pct) VALUES (?, ?, ?, ?, ?, ?, ?)", (1, 'EDR-1574', 'Corp Workstations', 88.0, 85.0, 76.0, 80.0))
                conn.commit()
            finally:
                conn.close()

            rollup = grc.audit_enterprise_server_posture()
            assert rollup["summary"]["pillars_total"] == 1575
            assert len(rollup["pillars"]) == 1575
            present = {p["key"] for p in rollup["pillars"]}
            for k in NEW_KEYS:
                assert k in present, f"Missing pillar {k} in rollup"
                res = getattr(grc, f"audit_{k}")()
                assert len(res["findings"]) >= 1, f"Expected >=1 finding for {k}, got {res}"

            from app.p4 import tenancy as _ten
            orig_auth = _ten.api_auth
            _ten.api_auth = lambda req, scope=None: {"user": "test-admin", "org_id": 1}
            try:
                r_json = client.get("/api/v1/compliance/server-ops-1575p-1675-combined-secops-cloud-infra-govcon-rollup-audit")
                assert r_json.status_code == 200
                body = r_json.json()
                assert body["pillar"] == "server_ops_1575p_1675_combined_secops_cloud_infra_govcon_rollup"
                assert len(body["findings"]) >= 5

                r_md = client.get("/api/v1/compliance/server-ops-1575p-1675-combined-secops-cloud-infra-govcon-rollup-audit?format=md")
                assert r_md.status_code == 200
                assert "1,575-Server / 1,675-Combined" in r_md.text
            finally:
                _ten.api_auth = orig_auth
    finally:
        shutil.rmtree(td, ignore_errors=True)
