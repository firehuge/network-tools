"""HISTORIC 1,600-Server / 1,700-Combined Landmark tests (v2550)."""
import importlib
import os
import shutil
import sqlite3
import tempfile
from fastapi.testclient import TestClient

NEW_KEYS = [
    "server_ops_shipley_gates_red_gold_or_ptw",
    "server_ops_shipley_oci_teaming_or_key_lois",
    "server_ops_prevailing_wage_base_fringe_or_whd",
    "server_ops_dcaa_indirect_ics_adequacy_or_floor",
    "server_ops_dcaa_wrap_ceiling_or_unbilled_var",
    "server_ops_cpars_cure_showcause_or_fapiis",
    "server_ops_nist_csf2_govern_cscrm_or_tier1",
    "server_ops_cisa_kev_bod2201_retest_or_exception",
    "server_ops_cas_ds1_gdm_401_or_dcaa_noncomp",
    "server_ops_govcon_subk_esrs_isr_ssr_or_flowdown",
    "server_ops_govcon_subk_socioeconomic_goals",
    "server_ops_cscrm_dfars7012_ndaa889_fasc_sam",
    "server_ops_cscrm_foci_hw_bom_taa_or_subtier",
    "server_ops_gfp_iuid_piee_inventory_or_ltdd",
    "server_ops_tina_ccpd_sweep_flowdown_or_dcaa",
    "server_ops_closeout_rates_claims_gfp_or_dd1594",
    "server_ops_ma_diligence_hunt_compromise_or_cfius",
    "server_ops_pqc_cnsa2_cbom_hsm_agility_or_m2302",
    "server_ops_ssdf_slsa_attest_sign_hermetic_kev",
    "server_ops_ai_rmf_m2410_redteam_killswitch",
    "server_ops_finops_focus_waste_untagged_anomaly",
    "server_ops_evms_dcma_ibr_ipmdar_or_otb",
    "server_ops_evms_cpi_spi_or_eac_overrun",
    "server_ops_ip_rights_dfars227_legend_or_challenge",
    "server_ops_1600p_1700_combined_landmark_govcon_pqc_csf2_kev_rollup",
]


def test_v2550_server_posture_1600p_1700_combined_landmark():
    td = tempfile.mkdtemp(prefix="mmit_v2550_")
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
                conn.execute("INSERT INTO k_govcon_shipley_proposal_gates (org_id, proposal_code, opportunity_name, agency_customer, contract_vehicle, current_gate, section_lm_matrix_complete, pink_team_passed, red_team_score, gold_team_exec_signed, ptw_model_validated) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'SHP-1576', 'Federal Cloud Mod', 'GSA', 'Alliant3', 'Gate3', 0, 0, 68, 0, 0))
                conn.execute("INSERT INTO k_govcon_shipley_proposal_gates (org_id, proposal_code, opportunity_name, agency_customer, contract_vehicle, current_gate, oci_conflict_flagged, oci_mitigation_plan_approved, teaming_agreements_executed, past_perf_cpars_verified, key_personnel_lois_signed) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'SHP-1577', 'Cyber SOC Recompete', 'DHS', 'OASIS+', 'Gate4', 1, 0, 0, 0, 0))
                conn.execute("INSERT INTO k_govcon_prevailing_wage_contracts (org_id, contract_code, contract_title, statute, wage_determination_no, wd_revision_current, labor_category, wd_min_base_rate_usd, actual_base_rate_usd, wd_min_fringe_rate_usd, actual_fringe_rate_usd, certified_payroll_current, open_whd_findings, compliance_owner) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'PWD-1578', 'Base Facilities O&M', 'SCA', 'WD-2015-4281', 0, 'Systems Tech II', 34.5, 31.0, 5.36, 4.2, 0, 1, 'svc-ops'))
                conn.execute("INSERT INTO k_govcon_dcaa_indirect_rate_pools (org_id, pool_code, pool_name, fiscal_year, business_unit, pool_type, cas_tier, ics_submitted, dcaa_adequacy_passed, provisional_rate_approved, unallowable_segregation_ok, floor_check_current) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'DCA-1579', 'G&A Pool FY26', 2026, 'Federal', 'G&A', 'Full', 0, 0, 0, 0, 0))
                conn.execute("INSERT INTO k_govcon_dcaa_indirect_rate_pools (org_id, pool_code, pool_name, fiscal_year, business_unit, pool_type, cas_tier, ceiling_wrap_rate, actual_wrap_rate, unbilled_variance_usd) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'DCA-1580', 'Overhead Pool FY26', 2026, 'Defense', 'Overhead', 'Modified', 1.85, 2.04, 240000.0))
                conn.execute("INSERT INTO k_govcon_cpars_evaluations (org_id, eval_code, contract_number, program_name, agency_name, eval_status, quality_rating, schedule_rating, cost_control_rating, management_rating, regulatory_rating, contractor_response_submitted, cure_notice_active, show_cause_notice_active, fapiis_adverse_entry, remediation_plan_approved) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'CPR-1581', 'W911-26-C-1581', 'Mission NetOps', 'DoD', 'in_review', 'Marginal', 'Marginal', 'Satisfactory', 'Marginal', 'Satisfactory', 0, 1, 0, 1, 0))
                conn.execute("INSERT INTO k_nist_csf2_function_profiles (org_id, profile_code, business_unit, profile_scope, gv_tier, target_tier, c_scrm_govern_integrated, board_risk_appetite_approved, sp800_53_crosswalk_mapped, continuous_telemetry_linked, open_tier1_subcategories) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'CSF-1582', 'Cloud Ops', 'Enterprise', 2, 3, 0, 0, 0, 0, 5))
                conn.execute("INSERT INTO k_cisa_kev_remediation_sla (org_id, kev_code, cve_id, vendor_product, affected_system, internet_facing, known_ransomware_campaign, remediation_status, scanner_retest_passed, compensating_control_verified, ciso_exception_signed) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'KEV-1583', 'CVE-2026-0001', 'Edge Appliance', 'DMZ Gateway', 1, 1, 'overdue', 0, 0, 0))
                conn.execute("INSERT INTO k_govcon_cas_disclosure_units (org_id, segment_code, business_segment, cas_tier, cas_award_volume_usd, ds1_submitted, ds1_adequacy_status, unilateral_change_pending, gdm_submitted_within_60d, cas_401_402_consistent, cas_403_418_home_office_ok, open_dcaa_noncompliance_count, cas_controller) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'CAS-1584', 'Space Systems', 'Full', 85000000.0, 0, 'inadequate', 1, 0, 0, 0, 2, 'svc-ops'))
                conn.execute("INSERT INTO k_govcon_subcontracting_plans (org_id, plan_code, contract_number, program_name, agency_name, esrs_isr_submitted, esrs_ssr_accepted, good_faith_effort_documented, flowdown_clauses_verified) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'SUB-1585', 'GS-35F-1585', 'Enterprise IT', 'GSA', 0, 0, 0, 0))
                conn.execute("INSERT INTO k_govcon_subcontracting_plans (org_id, plan_code, contract_number, program_name, agency_name, sb_goal_pct, sb_actual_pct, sdb_goal_pct, sdb_actual_pct, wosb_goal_pct, wosb_actual_pct, hubzone_goal_pct, hubzone_actual_pct, sdvosb_goal_pct, sdvosb_actual_pct) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'SUB-1586', 'GS-35F-1586', 'Cyber Modernization', 'VA', 35.0, 21.0, 10.0, 6.0, 5.0, 2.0, 3.0, 1.0, 5.0, 2.5))
                conn.execute("INSERT INTO k_cscrm_dfars7012_ndaa889_vendors (org_id, supplier_code, supplier_name, supply_tier, handles_cui_cdi, dfars_7012_flowdown_signed, dibnet_72h_reporting_ready, ndaa_889_prohibited_tech_free, fasc_exclusion_screened_clean, sam_debarment_clean) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'CSC-1587', 'Example Optics', 'Tier1', 1, 0, 0, 0, 0, 0))
                conn.execute("INSERT INTO k_cscrm_dfars7012_ndaa889_vendors (org_id, supplier_code, supplier_name, supply_tier, foci_foreign_ownership_flag, foci_mitigation_approved, hardware_provenance_bom_verified, taa_country_of_origin_compliant, subtier_flowdown_audited) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'CSC-1588', 'Example Silicon', 'Tier2', 1, 0, 0, 0, 0))
                conn.execute("INSERT INTO k_govcon_gfp_property_records (org_id, property_code, contract_number, item_description, property_category, acquisition_value_usd, iuid_required, iuid_registered_in_registry, piee_receipt_logged, inventory_reconciled, dcma_pmsa_rating, open_ltdd_cases, ltdd_reported_within_sla, property_custodian) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'GFP-1589', 'FA8750-26-C-1589', 'Test Oscilloscope', 'Equipment', 45000.0, 1, 0, 0, 0, 'Unsatisfactory', 1, 0, 'svc-ops'))
                conn.execute("INSERT INTO k_govcon_tina_pricing_submissions (org_id, submission_code, contract_or_mod, program_name, proposed_value_usd, exemption_type, exemption_documented, ccpd_package_submitted, sweep_completed_before_handshake, subcontractor_tina_flowdown_ok, open_dcaa_defective_pricing_audit, pricing_director) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'TIN-1590', 'MOD-P00014', 'Radar Upgrade', 6500000.0, 'None', 0, 0, 0, 0, 1, 'svc-ops'))
                conn.execute("INSERT INTO k_govcon_contract_closeout_cases (org_id, closeout_code, contract_number, program_name, contract_type, final_rates_settled, release_of_claims_signed, patent_royalty_cleared, property_and_gfp_cleared, dd1594_filed, final_invoice_submitted, closeout_specialist) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'CLS-1591', 'N00024-22-C-1591', 'Fleet Analytics', 'CPFF', 0, 0, 0, 0, 0, 0, 'svc-ops'))
                conn.execute("INSERT INTO k_ma_cyber_due_diligence_deals (org_id, deal_code, target_name, deal_stage, threat_hunt_complete, active_compromise_found, network_isolation_verified, sso_mfa_enforced, critical_vulns_open, cfius_foci_cleared, tsa_exit_plan_approved) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'MAD-1592', 'Example Acquisition Co', 'Diligence', 0, 1, 0, 0, 4, 0, 0))
                conn.execute("INSERT INTO k_pqc_cnsa2_crypto_systems (org_id, crypto_code, system_name, system_tier, harvest_now_decrypt_later_risk, cbom_inventory_complete, current_key_exchange, current_signature_alg, symmetric_cipher, pqc_migration_status, hsm_fips140_3_pqc_ready, crypto_agility_verified, omb_m2302_annual_reported) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'PQC-1593', 'Root PKI Core', 'Tier0', 1, 0, 'RSA-2048', 'RSA-SHA256', 'AES-256-GCM', 'not_started', 0, 0, 0))
                conn.execute("INSERT INTO k_ssdf_slsa_software_releases (org_id, release_code, product_name, slsa_build_level, sbom_format, cisa_self_attestation_signed, ed25519_or_sigstore_signed, hermetic_ephemeral_build, vex_triage_current, open_kev_in_sbom_count, open_critical_osv_cves) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'SLS-1594', 'Platform Collector', 'L1', 'CycloneDX', 0, 0, 0, 0, 2, 3))
                conn.execute("INSERT INTO k_ai_rmf_eu_ai_act_systems (org_id, system_code, system_name, business_owner, risk_tier, deployment_env, model_provider, omb_m2410_safety_impacting, model_card_published, human_oversight_enabled, red_team_passed, training_data_provenance_ok, bias_fairness_tested, incident_kill_switch_tested, eu_ai_act_registered) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'AIR-1595', 'Risk Triage LLM', 'svc-ops', 'high', 'prod', 'Example AI', 1, 0, 0, 0, 0, 0, 0, 0))
                conn.execute("INSERT INTO k_finops_focus_v11_governance (org_id, finops_code, account_name, cloud_provider, untagged_spend_pct, open_cost_anomalies, anomaly_alerting_enabled, chargeback_showback_active, unit_economics_kpi_defined) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'FIN-1596', 'Prod AWS Core', 'AWS', 24.5, 3, 0, 0, 0))
                conn.execute("INSERT INTO k_govcon_evms_programs (org_id, program_code, contract_number, program_name, agency_name, dcma_evms_validated, ibr_completed, ipmdar_current, var_submitted, otb_unapproved) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'EVM-1597', 'HQ0858-26-C-1597', 'Sensor Grid', 'MDA', 0, 0, 0, 0, 1))
                conn.execute("INSERT INTO k_govcon_evms_programs (org_id, program_code, contract_number, program_name, agency_name, bac_usd, bcws_usd, bcwp_usd, acwp_usd, eac_usd) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'EVM-1598', 'HQ0858-26-C-1598', 'Comms Modernization', 'USAF', 10000000.0, 5000000.0, 4000000.0, 5200000.0, 12500000.0))
                conn.execute("INSERT INTO k_govcon_ip_data_rights_assets (org_id, asset_code, contract_number, ip_asset_name, asset_type, asserted_rights_tier, pre_award_assertion_filed, restrictive_legend_verified, private_expense_proof_on_file, open_gov_rights_challenge, subcontractor_ip_flowdown_ok, estimated_ip_value_usd, ip_counsel_owner) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'IPR-1599', 'N00014-26-C-1599', 'Telemetry SDK', 'Computer Software', 'Restricted', 0, 0, 0, 1, 0, 2500000.0, 'svc-ops'))
                conn.commit()
            finally:
                conn.close()

            rollup = grc.audit_enterprise_server_posture()
            assert rollup["summary"]["pillars_total"] == 1600
            assert len(rollup["pillars"]) == 1600
            assert rollup["summary"]["pillars_total"] + 100 == 1700
            present = {p["key"] for p in rollup["pillars"]}
            for k in NEW_KEYS:
                assert k in present, f"Missing pillar {k} in rollup"
                res = getattr(grc, f"audit_{k}")()
                assert len(res["findings"]) >= 1, f"Expected >=1 finding for {k}, got {res}"

            from app.p4 import tenancy as _ten
            orig_auth = _ten.api_auth
            _ten.api_auth = lambda req, scope=None: {"user": "test-admin", "org_id": 1}
            try:
                r_json = client.get("/api/v1/compliance/server-ops-1600p-1700-combined-landmark-govcon-pqc-csf2-kev-rollup-audit")
                assert r_json.status_code == 200
                body = r_json.json()
                assert body["pillar"] == "server_ops_1600p_1700_combined_landmark_govcon_pqc_csf2_kev_rollup"
                assert len(body["findings"]) >= 5

                r_md = client.get("/api/v1/compliance/server-ops-1600p-1700-combined-landmark-govcon-pqc-csf2-kev-rollup-audit?format=md")
                assert r_md.status_code == 200
                assert "1,600-Server / 1,700-Combined" in r_md.text
            finally:
                _ten.api_auth = orig_auth
    finally:
        shutil.rmtree(td, ignore_errors=True)
