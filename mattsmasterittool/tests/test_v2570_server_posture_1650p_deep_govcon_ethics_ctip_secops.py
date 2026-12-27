"""1,650-Server / 1,750-Combined HIPAA, AI Governance, FinOps & GovCon tests (v2570)."""
import importlib
import os
import shutil
import sqlite3
import tempfile
from fastapi.testclient import TestClient

NEW_KEYS = [
    "server_ops_hipaa_ephi_baa_rbac_breach_sra",
    "server_ops_hipaa_ephi_fips_tls_6yr_ocr",
    "server_ops_ai_gov_impact_bias_redteam_omb",
    "server_ops_ai_gov_cui_zdr_oversight_card",
    "server_ops_finops_budget_eom_forecast_spike",
    "server_ops_finops_budget_clin_focus_untagged",
    "server_ops_past_perf_cpars_cost_mgmt_unsat",
    "server_ops_past_perf_cor_naics_or_pop_gap",
    "server_ops_dcaa_ytd_vs_provisional_rate_var",
    "server_ops_kev_catalog_ransomware_no_action",
    "server_ops_cpars_rebuttal_narrative_or_notice",
    "server_ops_contract_mod_unhashed_or_no_doc",
    "server_ops_clause_flowdown_ecfr_or_oblig",
    "server_ops_ecfr_key_govcon_parts_coverage",
    "server_ops_ecfr_titles_currency_or_counts",
    "server_ops_fedreg_rules_pubdate_or_cfr_refs",
    "server_ops_prevailing_wage_wd_effective_gap",
    "server_ops_subk_esrs_due_or_mentor_protege",
    "server_ops_tina_handshake_date_or_director",
    "server_ops_cas_full_coverage_50m_adequacy",
    "server_ops_closeout_quick_eligible_stalled",
    "server_ops_ma_high_value_zero_escrow_risk",
    "server_ops_ssdf_slsa_owner_or_zero_artifacts",
    "server_ops_gfp_high_value_inventory_custodian",
    "server_ops_1650p_1750_combined_hipaa_ai_finops_govcon_rollup",
]


def test_v2570_server_posture_1650p_deep_govcon_ethics_ctip_secops():
    td = tempfile.mkdtemp(prefix="mmit_v2570_")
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
                conn.execute("INSERT OR REPLACE INTO k_hipaa_ephi_systems (org_id, system_code, system_name, entity_role, business_unit, regime, baa_executed_current, min_necessary_rbac_pct, breach_60d_notify_playbook_tested, last_sra_assessment_date) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'HIP-1626', 'EHR Claims Vault', 'Business Associate', 'Health Ops', 'HIPAA', 0, 81.0, 0, ''))
                conn.execute("INSERT OR REPLACE INTO k_hipaa_ephi_systems (org_id, system_code, system_name, entity_role, business_unit, regime, ephi_encryption_at_rest_fips, ephi_tls_in_transit_enforced, audit_logs_immutable_6yr, open_ocr_risk_findings) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'HIP-1627', 'Imaging PACS', 'Covered Entity', 'Clinical', 'HIPAA', 0, 0, 0, 2))
                conn.execute("INSERT OR REPLACE INTO k_ai_governance_systems (org_id, system_code, system_name, model_provider, risk_tier, ai_impact_assessment_done, bias_drift_eval_passed, last_red_team_date, omb_inventory_registered) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'AIG-1628', 'Contract Summarizer', 'Example LLM', 'high', 0, 0, '', 0))
                conn.execute("INSERT OR REPLACE INTO k_ai_governance_systems (org_id, system_code, system_name, model_provider, risk_tier, processes_cui_or_pii, zero_data_retention_enforced, human_oversight_enabled, model_card_published) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'AIG-1629', 'Claims Copilot', 'Example LLM', 'high', 1, 0, 0, 0))
                conn.execute("INSERT OR REPLACE INTO k_finops_cloud_budgets (org_id, account_code, account_name, provider, environment, billing_period, monthly_budget_usd, forecast_eom_usd, anomaly_spike_pct) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'FNB-1630', 'Prod AWS GovCloud', 'AWS', 'prod', '2026-12', 50000.0, 64000.0, 28.0))
                conn.execute("INSERT OR REPLACE INTO k_finops_cloud_budgets (org_id, account_code, account_name, provider, environment, billing_period, clin_chargeback_reconciled, focus_schema_compliant, untagged_spend_pct) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'FNB-1631', 'Prod Azure Gov', 'Azure', 'prod', '2026-12', 0, 0, 19.5))
                conn.execute("INSERT OR REPLACE INTO k_past_perf (org_id, contract_number, title, customer_agency, cpars_cost, cpars_management, cpars_quality, cpars_schedule) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (1, 'W911-26-C-1632', 'Enterprise Network Ops', 'DoD', 'Marginal', 'Unsatisfactory', 'Satisfactory', 'Satisfactory'))
                conn.execute("INSERT OR REPLACE INTO k_past_perf (org_id, contract_number, title, customer_agency, cor_name, naics, pop_start, capabilities) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (1, 'GS-35F-1633', 'Cloud Migration Support', 'GSA', '', '', '', ''))
                conn.execute("INSERT OR REPLACE INTO k_govcon_dcaa_indirect_rate_pools (org_id, pool_code, pool_name, fiscal_year, business_unit, pool_type, cas_tier, provisional_rate_pct, actual_ytd_rate_pct, ics_due_date) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'DCA-1634', 'Fringe Pool FY26', 2026, 'Civilian', 'Fringe', 'Full', 31.0, 36.5, ''))
                conn.execute("INSERT OR REPLACE INTO kev_catalog_entries (cve_id, vendor_project, product, vulnerability_name, known_ransomware_use, required_action, due_date) VALUES (?, ?, ?, ?, ?, ?, ?)", ('CVE-2026-1635', 'ExampleVendor', 'EdgeRouter', 'RCE', 'Known', '', ''))
                conn.execute("INSERT OR REPLACE INTO k_cpars (contract_id, period, interim_or_final, notice_date, narrative_ref, rebuttal_deadline, status) VALUES (?, ?, ?, ?, ?, ?, ?)", (1636, '2026-Q4', 'interim', '', '', '', 'open'))
                conn.execute("INSERT OR REPLACE INTO k_mods (contract_id, mod_no, kind, effective, doc_ref, doc_sha256) VALUES (?, ?, ?, ?, ?, ?)", (1637, 'P00037', 'Funding', '', '', ''))
                conn.execute("INSERT OR REPLACE INTO k_clauses (number, title, source, flowdown_required, ecfr_ref, text_ref, obligations) VALUES (?, ?, ?, ?, ?, ?, ?)", ('FAR 52.204-21', 'Basic Safeguarding', 'FAR', 1, '', '', ''))
                conn.execute("INSERT OR REPLACE INTO k_ecfr_parts (title_num, chapter_id, part_id, part_label, section_count, is_key_govcon, fetched_ts) VALUES (?, ?, ?, ?, ?, ?, ?)", (48, '1', '52', '', 0, 1, ''))
                conn.execute("INSERT OR REPLACE INTO k_ecfr_titles (title_num, name, latest_amended_on, up_to_date_as_of, part_count) VALUES (?, ?, ?, ?, ?)", (99, 'Federal Acquisition Regulations System', '', '', 0))
                conn.execute("INSERT OR REPLACE INTO k_fedreg_rules (document_number, doc_type, title, publication_date, agencies_json, cfr_references_json) VALUES (?, ?, ?, ?, ?, ?)", ('2026-16410', 'RULE', 'FAR Cyber Rule', '', '', ''))
                conn.execute("INSERT OR REPLACE INTO k_govcon_prevailing_wage_contracts (org_id, contract_code, contract_title, statute, wage_determination_no, wd_effective_date, labor_category, wd_min_base_rate_usd, actual_base_rate_usd, wd_min_fringe_rate_usd, actual_fringe_rate_usd, compliance_owner) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'PWD-1642', 'Depot Logistics', 'SCA', '', '', 'Logistics Clerk', 24.0, 25.0, 5.0, 5.0, ''))
                conn.execute("INSERT OR REPLACE INTO k_govcon_subcontracting_plans (org_id, plan_code, contract_number, program_name, agency_name, total_subcontract_dollars_usd, esrs_isr_due_date, mentor_protege_active) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (1, 'SUB-1643', 'W911-26-C-1643', 'Major Defense IT', 'DoD', 12000000.0, '', 0))
                conn.execute("INSERT OR REPLACE INTO k_govcon_tina_pricing_submissions (org_id, submission_code, contract_or_mod, program_name, proposed_value_usd, exemption_type, ccpd_package_submitted, handshake_date, pricing_director) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'TIN-1644', 'MOD-P00044', 'SATCOM Payload', 3500000.0, 'None', 1, '', ''))
                conn.execute("INSERT OR REPLACE INTO k_govcon_cas_disclosure_units (org_id, segment_code, business_segment, cas_tier, cas_award_volume_usd, ds1_adequacy_status, cas_controller) VALUES (?, ?, ?, ?, ?, ?, ?)", (1, 'CAS-1645', 'Missile Systems', 'Full', 75000000.0, 'pending', ''))
                conn.execute("INSERT OR REPLACE INTO k_govcon_contract_closeout_cases (org_id, closeout_code, contract_number, program_name, contract_type, quick_closeout_eligible, final_invoice_submitted, closeout_specialist) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (1, 'CLS-1646', 'GS-00F-1646', 'Advisory Task', 'FFP', 1, 0, ''))
                conn.execute("INSERT OR REPLACE INTO k_ma_cyber_due_diligence_deals (org_id, deal_code, target_name, deal_stage, deal_value_usd, escrow_holdback_usd, critical_vulns_open) VALUES (?, ?, ?, ?, ?, ?, ?)", (1, 'MAD-1647', 'Example Cyber Target', 'Signing', 45000000.0, 0.0, 3))
                conn.execute("INSERT OR REPLACE INTO k_ssdf_slsa_software_releases (org_id, release_code, product_name, slsa_build_level, sbom_format, artifact_count, release_owner) VALUES (?, ?, ?, ?, ?, ?, ?)", (1, 'SLS-1648', 'Telemetry Daemon', 'L2', 'CycloneDX', 0, ''))
                conn.execute("INSERT OR REPLACE INTO k_govcon_gfp_property_records (org_id, property_code, contract_number, item_description, property_category, acquisition_value_usd, last_physical_inventory_date, dcma_pmsa_rating, property_custodian) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'GFP-1649', 'FA8750-26-C-1649', 'Satellite Transponder', 'Equipment', 120000.0, '', 'Satisfactory', ''))
                conn.commit()
            finally:
                conn.close()

            rollup = grc.audit_enterprise_server_posture()
            assert rollup["summary"]["pillars_total"] == 1700
            assert len(rollup["pillars"]) == 1700
            assert rollup["summary"]["pillars_total"] + 100 == 1800
            present = {p["key"] for p in rollup["pillars"]}
            for k in NEW_KEYS:
                assert k in present, f"Missing pillar {k} in rollup"
                res = getattr(grc, f"audit_{k}")()
                assert len(res["findings"]) >= 1, f"Expected >=1 finding for {k}, got {res}"

            from app.p4 import tenancy as _ten
            orig_auth = _ten.api_auth
            _ten.api_auth = lambda req, scope=None: {"user": "test-admin", "org_id": 1}
            try:
                r_json = client.get("/api/v1/compliance/server-ops-1650p-1750-combined-hipaa-ai-finops-govcon-rollup-audit")
                assert r_json.status_code == 200
                body = r_json.json()
                assert body["pillar"] == "server_ops_1650p_1750_combined_hipaa_ai_finops_govcon_rollup"
                assert len(body["findings"]) >= 5

                r_md = client.get("/api/v1/compliance/server-ops-1650p-1750-combined-hipaa-ai-finops-govcon-rollup-audit?format=md")
                assert r_md.status_code == 200
                assert "1,650-Server / 1,750-Combined" in r_md.text
            finally:
                _ten.api_auth = orig_auth
    finally:
        shutil.rmtree(td, ignore_errors=True)
