"""1,625-Server / 1,725-Combined Deep GovCon, Privacy, Cloud & SecOps tests (v2560)."""
import importlib
import os
import shutil
import sqlite3
import tempfile
from fastapi.testclient import TestClient

NEW_KEYS = [
    "server_ops_nispom_fcl_cv_sva_or_reinvest",
    "server_ops_nispom_insider_kmp_scif_travel",
    "server_ops_oci_co_disclosure_firewall_nda",
    "server_ops_oci_recusal_subk_or_protest",
    "server_ops_domestic_sourcing_baa_taa_berry",
    "server_ops_domestic_sourcing_cert_waiver_exp",
    "server_ops_csf2_six_function_tier_shortfall",
    "server_ops_csf2_action_plan_or_stale_assess",
    "server_ops_cpars_marginal_unsat_or_no_rec",
    "server_ops_prevailing_wage_poster_subk_backwage",
    "server_ops_finops_focus_budget_overrun_waste",
    "server_ops_finops_focus_ri_sp_commitment_gap",
    "server_ops_gfp_dcma_pmsa_or_disposition_close",
    "server_ops_ai_rmf_m2410_safety_redteam_date",
    "server_ops_tina_cert_date_or_price_reduction",
    "server_ops_ma_data_residency_tsa_or_day90",
    "server_ops_ssdf_slsa_level_pct_or_attest_date",
    "server_ops_cas_ds1_revision_or_cost_impact",
    "server_ops_closeout_unliquidated_or_phys_date",
    "server_ops_pqc_cnsa2_weak_kex_or_stale_cbom",
    "server_ops_cisa_kev_ransomware_internet_sla",
    "server_ops_ip_rights_sbir_expiry_high_value",
    "server_ops_cscrm_uei_or_stale_vendor_screen",
    "server_ops_evms_mgmt_reserve_or_ibr_due",
    "server_ops_1625p_1725_combined_nispom_oci_baa_csf2_finops_rollup",
]


def test_v2560_server_posture_1625p_deep_govcon_privacy_cloud_secops():
    td = tempfile.mkdtemp(prefix="mmit_v2560_")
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
                conn.execute("INSERT INTO k_govcon_nispom_facilities (org_id, facility_code, cage_code, facility_name, fcl_level, overdue_reinvestigations, cv_enrolled_pct, dcsa_sva_rating, fso_certified) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'NIS-1601', '1A2B3', 'East Operations Center', 'Top Secret', 3, 82.0, 'Marginal', 0))
                conn.execute("INSERT INTO k_govcon_nispom_facilities (org_id, facility_code, cage_code, facility_name, fcl_level, safeguarding_authorized, dcsa_sva_rating, insider_threat_program_ok, kmp_list_current, scif_accreditation_current, unreported_foreign_travel_incidents, self_inspection_completed) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'NIS-1602', '4C5D6', 'West Classified Lab', 'Top Secret', 1, 'Satisfactory', 0, 0, 0, 2, 0))
                conn.execute("INSERT INTO k_govcon_oci_mitigation_plans (org_id, plan_code, contract_or_rfp, program_name, oci_category, co_disclosure_submitted, co_plan_approved, firewall_enclave_enforced, nda_attestations_complete, contract_value_usd, ethics_officer) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'OCI-1603', 'RFP-26-1603', 'SETA Support', 'Biased Ground Rules', 0, 0, 0, 0, 14000000.0, 'svc-ops'))
                conn.execute("INSERT INTO k_govcon_oci_mitigation_plans (org_id, plan_code, contract_or_rfp, program_name, oci_category, recusal_list_current, subcontractor_oci_cleared, open_protest_or_inquiry, last_audit_date, contract_value_usd, ethics_officer) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'OCI-1604', 'RFP-26-1604', 'Advisory Services', 'Unequal Access', 0, 0, 1, '', 9500000.0, 'svc-ops'))
                conn.execute("INSERT INTO k_govcon_domestic_sourcing_items (org_id, item_code, contract_number, product_name, regime, country_of_origin, taa_designated_country, domestic_content_pct, berry_compliant, bom_origin_cert_on_file, waiver_approved, contract_value_usd, supplier_name, sourcing_owner) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'DOM-1605', 'W56HZV-26-C-1605', 'Ruggedized Switch', 'BAA', 'Non-Designated', 0, 42.0, 0, 0, 0, 3200000.0, 'Example Hardware', 'svc-ops'))
                conn.execute("INSERT INTO k_govcon_domestic_sourcing_items (org_id, item_code, contract_number, product_name, regime, country_of_origin, taa_designated_country, domestic_content_pct, berry_compliant, bom_origin_cert_on_file, cert_expiry_date, waiver_approved, waiver_expiry_date, contract_value_usd, supplier_name, sourcing_owner) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'DOM-1606', 'W56HZV-26-C-1606', 'Optical Transceiver', 'TAA', 'USA', 1, 85.0, 1, 1, '', 1, '', 1100000.0, 'Example Optics', 'svc-ops'))
                conn.execute("INSERT INTO k_nist_csf2_function_profiles (org_id, profile_code, business_unit, profile_scope, gv_tier, id_tier, pr_tier, de_tier, rs_tier, rc_tier, target_tier) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'CSF-1607', 'Core Platform', 'Enterprise', 2, 2, 2, 1, 2, 1, 3))
                conn.execute("INSERT INTO k_nist_csf2_function_profiles (org_id, profile_code, business_unit, profile_scope, gv_tier, target_tier, current_vs_target_action_plan, last_assessment_date) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (1, 'CSF-1608', 'Edge Services', 'Cloud', 3, 3, 0, ''))
                conn.execute("INSERT INTO k_govcon_cpars_evaluations (org_id, eval_code, contract_number, program_name, agency_name, eval_status, quality_rating, schedule_rating, cost_control_rating, management_rating, regulatory_rating, would_recommend_again) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'CPR-1609', 'FA8650-26-C-1609', 'Cyber Analytics', 'USAF', 'final', 'Marginal', 'Unsatisfactory', 'Satisfactory', 'Satisfactory', 'Satisfactory', 0))
                conn.execute("INSERT INTO k_govcon_prevailing_wage_contracts (org_id, contract_code, contract_title, statute, wage_determination_no, labor_category, wd_min_base_rate_usd, actual_base_rate_usd, wd_min_fringe_rate_usd, actual_fringe_rate_usd, dol_poster_verified, subcontractor_flowdown_verified, estimated_back_wage_usd, last_payroll_filing_date, compliance_owner) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'PWD-1610', 'Campus Network Support', 'DBA', 'WD-2026-1001', 'Field Cable Tech', 38.0, 38.0, 5.5, 5.5, 0, 0, 18500.0, '', 'svc-ops'))
                conn.execute("INSERT INTO k_finops_focus_v11_governance (org_id, finops_code, account_name, cloud_provider, monthly_budget_usd, monthly_billed_usd, idle_waste_usd) VALUES (?, ?, ?, ?, ?, ?, ?)", (1, 'FIN-1611', 'Prod Azure Hub', 'Azure', 80000.0, 98500.0, 12400.0))
                conn.execute("INSERT INTO k_finops_focus_v11_governance (org_id, finops_code, account_name, cloud_provider, commitment_utilization_pct, commitment_ratio_pct, last_rightsizing_date) VALUES (?, ?, ?, ?, ?, ?, ?)", (1, 'FIN-1612', 'Prod GCP Core', 'GCP', 71.0, 44.0, ''))
                conn.execute("INSERT INTO k_govcon_gfp_property_records (org_id, property_code, contract_number, item_description, property_category, acquisition_value_usd, dcma_pmsa_rating, disposition_closeout_pending, last_physical_inventory_date, property_custodian) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'GFP-1613', 'N00174-26-C-1613', 'Spectrum Analyzer', 'Test Gear', 62000.0, 'Deficient', 1, '', 'svc-ops'))
                conn.execute("INSERT INTO k_ai_rmf_eu_ai_act_systems (org_id, system_code, system_name, business_owner, risk_tier, deployment_env, model_provider, omb_m2410_safety_impacting, red_team_eval_date, red_team_passed, human_oversight_enabled) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'AIR-1614', 'Autopilot Classifier', 'svc-ops', 'high', 'prod', 'Example AI', 1, '', 0, 0))
                conn.execute("INSERT INTO k_govcon_tina_pricing_submissions (org_id, submission_code, contract_or_mod, program_name, proposed_value_usd, exemption_type, exemption_documented, cert_signed_date, estimated_price_reduction_usd, pricing_director) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'TIN-1615', 'MOD-P00022', 'Comms Refresh', 4200000.0, 'None', 0, '', 310000.0, 'svc-ops'))
                conn.execute("INSERT INTO k_ma_cyber_due_diligence_deals (org_id, deal_code, target_name, deal_stage, data_residency_verified, tsa_end_date, tsa_exit_plan_approved, day90_integration_pct) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (1, 'MAD-1616', 'Example Telemetry Inc', 'Post-Close', 0, '2026-12-31', 0, 52.0))
                conn.execute("INSERT INTO k_ssdf_slsa_software_releases (org_id, release_code, product_name, slsa_build_level, sbom_format, ssdf_practices_verified_pct, last_attestation_date) VALUES (?, ?, ?, ?, ?, ?, ?)", (1, 'SLS-1617', 'Edge Agent', 'L1', 'SPDX', 74.0, ''))
                conn.execute("INSERT INTO k_govcon_cas_disclosure_units (org_id, segment_code, business_segment, cas_tier, cas_award_volume_usd, ds1_adequacy_status, ds1_last_revision_date, estimated_cost_impact_usd, cas_controller) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'CAS-1618', 'Cyber Division', 'Full', 60000000.0, 'adequate', '', 175000.0, 'svc-ops'))
                conn.execute("INSERT INTO k_govcon_contract_closeout_cases (org_id, closeout_code, contract_number, program_name, contract_type, physical_completion_date, unliquidated_funds_usd, closeout_specialist) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (1, 'CLS-1619', 'W912-23-C-1619', 'Logistics Cloud', 'T&M', '', 145000.0, 'svc-ops'))
                conn.execute("INSERT INTO k_pqc_cnsa2_crypto_systems (org_id, crypto_code, system_name, system_tier, current_key_exchange, current_signature_alg, symmetric_cipher, pqc_migration_status, last_cbom_scan_date) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'PQC-1620', 'VPN Concentrator', 'Tier1', 'RSA-2048', 'RSA-SHA1', 'AES-256-GCM', 'planning', ''))
                conn.execute("INSERT INTO k_cisa_kev_remediation_sla (org_id, kev_code, cve_id, vendor_product, affected_system, internet_facing, known_ransomware_campaign, remediation_status) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (1, 'KEV-1621', 'CVE-2026-1621', 'SSL VPN', 'Perimeter Gateway', 1, 1, 'open'))
                conn.execute("INSERT INTO k_govcon_ip_data_rights_assets (org_id, asset_code, contract_number, ip_asset_name, asset_type, asserted_rights_tier, sbir_protection_expiry_date, restrictive_legend_verified, estimated_ip_value_usd, ip_counsel_owner) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'IPR-1622', 'FA8649-26-C-1622', 'RF Signal Core', 'Technical Data', 'SBIR Data Rights', '', 0, 3800000.0, 'svc-ops'))
                conn.execute("INSERT INTO k_cscrm_dfars7012_ndaa889_vendors (org_id, supplier_code, supplier_name, uei_code, supply_tier, last_screening_date) VALUES (?, ?, ?, ?, ?, ?)", (1, 'CSC-1623', 'Example Micro', '', 'Tier1', ''))
                conn.execute("INSERT INTO k_govcon_evms_programs (org_id, program_code, contract_number, program_name, agency_name, bac_usd, mgmt_reserve_usd, ibr_completed, ibr_due_date) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'EVM-1624', 'N00019-26-C-1624', 'Avionics Bus', 'NAVAIR', 20000000.0, 300000.0, 0, ''))
                conn.commit()
            finally:
                conn.close()

            rollup = grc.audit_enterprise_server_posture()
            assert rollup["summary"]["pillars_total"] == 1625
            assert len(rollup["pillars"]) == 1625
            assert rollup["summary"]["pillars_total"] + 100 == 1725
            present = {p["key"] for p in rollup["pillars"]}
            for k in NEW_KEYS:
                assert k in present, f"Missing pillar {k} in rollup"
                res = getattr(grc, f"audit_{k}")()
                assert len(res["findings"]) >= 1, f"Expected >=1 finding for {k}, got {res}"

            from app.p4 import tenancy as _ten
            orig_auth = _ten.api_auth
            _ten.api_auth = lambda req, scope=None: {"user": "test-admin", "org_id": 1}
            try:
                r_json = client.get("/api/v1/compliance/server-ops-1625p-1725-combined-nispom-oci-baa-csf2-finops-rollup-audit")
                assert r_json.status_code == 200
                body = r_json.json()
                assert body["pillar"] == "server_ops_1625p_1725_combined_nispom_oci_baa_csf2_finops_rollup"
                assert len(body["findings"]) >= 5

                r_md = client.get("/api/v1/compliance/server-ops-1625p-1725-combined-nispom-oci-baa-csf2-finops-rollup-audit?format=md")
                assert r_md.status_code == 200
                assert "1,625-Server / 1,725-Combined" in r_md.text
            finally:
                _ten.api_auth = orig_auth
    finally:
        shutil.rmtree(td, ignore_errors=True)
