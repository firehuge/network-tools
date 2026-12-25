"""1,525-Server / 1,625-Combined Privacy, SOC M-21-31, TPRM, SCRM, NDAA 889 & OT Purdue tests (v2520)."""
import importlib
import os
import sqlite3
import tempfile
from fastapi.testclient import TestClient

NEW_KEYS = [
    "server_ops_soc_m2131_retention_signing_or_24x7",
    "server_ops_soc_m2131_mttd_mttr_soar_or_crit",
    "server_ops_soc2_type2_bridge_cuec_or_exceptions",
    "server_ops_privacy_ropa_art30_dpia_or_scc_tia",
    "server_ops_privacy_dsar_30d_overdue_or_purge",
    "server_ops_privacy_gpc_optout_or_regulator",
    "server_ops_physical_pe_badge_cctv_or_tailgate",
    "server_ops_sec_awareness_learners_or_role_based",
    "server_ops_sec_board_briefings_charter_playbook",
    "server_ops_section508_vpat_acr_or_a11y_defects",
    "server_ops_section508_screenreader_kb_roadmap",
    "server_ops_tech_debt_unpatched_busfactor_runbook",
    "server_ops_vendor_tprm_bridge_cuec_or_dpa_baa",
    "server_ops_vendor_tprm_critical_findings_age",
    "server_ops_scrm_flowdown_7012_889_or_foci",
    "server_ops_sb_subcontract_esrs_or_good_faith",
    "server_ops_contract_closeout_dd882_voucher_rates",
    "server_ops_ma_novation_pkg_oci_or_spoliation",
    "server_ops_supply_origin_889_part_ab_or_metals",
    "server_ops_zt_gov_mfa_edr_or_east_west",
    "server_ops_zt_gov_budget_poam_or_sponsor",
    "server_ops_ot_purdue_idmz_jump_sis_or_kiosk",
    "server_ops_ot_purdue_egress_ics_cve_or_sensor",
    "server_ops_contract_closeout_holdback_or_rea",
    "server_ops_1525p_1625_combined_privacy_soc_infra_rollup",
]
NEW_SLUGS = [k.replace("_", "-") + "-audit" for k in NEW_KEYS]


def test_v2520_server_posture_1525p_privacy_soc_infra():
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
                "INSERT INTO k_soc_siem_m2131_programs (org_id, program_code, program_name, active_retention_months, cold_retention_months, tamper_evident_signing, soc_24x7_staffed, mttd_target_minutes, mttd_actual_minutes, mttr_target_minutes, mttr_actual_minutes, open_crit_unacknowledged, status) VALUES (1, 'SOC-01', 'Core SOC', 6, 12, 0, 0, 15, 45, 60, 180, 3, 'active')"
            )
            con.execute(
                "INSERT INTO k_soc2_type2_reports (org_id, report_code, service_name, entity_role, opinion_type, in_scope_tsc, bridge_letter_current, cuec_mapped_verified, subservice_carveout_reviewed, open_exceptions, controls_tested_effective_pct) VALUES (1, 'SOC2-01', 'Cloud Platform', 'service_org', 'qualified', 'Security,Availability', 0, 0, 0, 2, 84.0)"
            )
            con.execute(
                "INSERT INTO k_privacy_ropa_dsar_systems (org_id, system_code, system_name, jurisdiction_scope, data_category, ropa_art30_current, dpia_art35_completed, scc_tia_transfer_valid, breach_72h_runbook_tested, dsar_overdue_30d_count, retention_purge_automated_pct) VALUES (1, 'PRV-01', 'CRM Data Lake', 'EU/US', 'PII', 0, 0, 0, 0, 4, 55.0)"
            )
            con.execute(
                "INSERT INTO k_privacy_dsar_breach_programs (org_id, program_code, program_name, overdue_dsar_count, scc_tia_signed, dpia_completed, gpc_optout_honored, open_regulator_inquiries) VALUES (1, 'DSR-01', 'Global Privacy', 3, 0, 0, 0, 1)"
            )
            con.execute(
                "INSERT INTO k_physical_facility_pe_sites (org_id, site_code, site_name, badge_mfa_server_room, cctv_retention_days, visitor_escort_log_verified, env_fire_hvac_monitored, open_tailgate_findings) VALUES (1, 'SITE-01', 'Primary DC', 0, 30, 0, 0, 2)"
            )
            con.execute(
                "INSERT INTO k_sec_awareness_board_programs (org_id, program_code, business_unit, status, annual_awareness_complete_pct, newhire_30d_complete_pct, role_based_dev_admin_pct, overdue_learners_count, board_briefings_last_12m, sec_materiality_playbook_tested, ciso_board_charter_current) VALUES (1, 'SAW-01', 'Engineering', 'active', 78.0, 80.0, 65.0, 12, 1, 0, 0)"
            )
            con.execute(
                "INSERT INTO k_section508_vpat_products (product_code, product_name, business_unit, product_channel, acr_published, critical_a11y_defects, serious_a11y_defects, automated_scan_pass_pct, manual_screen_reader_tested, keyboard_only_navigable, remediation_roadmap_approved, status) VALUES ('P508-01', 'Citizen Portal', 'Digital', 'web', 0, 2, 3, 81.0, 0, 0, 0, 'active')"
            )
            con.execute(
                "INSERT INTO k_tech_debt_modernization_apps (app_code, app_name, business_unit, app_tier, runtime_stack, security_patches_available, sme_bus_factor, runbook_documented, retirement_plan_approved, status) VALUES ('LEG-01', 'Billing Core', 'Finance', 'tier1', 'java8', 0, 1, 0, 0, 'active')"
            )
            con.execute(
                "INSERT INTO k_vendor_tprm_assessments (org_id, vendor_code, vendor_name, tier, service_category, bridge_letter_signed, cuec_mapped, single_source_spof, open_critical_findings, oldest_finding_age_days, dpa_baa_signed) VALUES (1, 'VND-01', 'Example Cloud', 'tier1', 'saas', 0, 0, 1, 2, 65, 0)"
            )
            con.execute(
                "INSERT INTO k_scrm_subcontractor_flowdowns (sub_code, supplier_name, cage_code, supplier_tier, handles_cui, dfars_7012_flowdown_signed, ndaa_889_rep_current, foci_risk_flag, subtier_visibility_verified, open_scrm_poam_count, status) VALUES ('SUB-01', 'SubTier Ops', '2XYZ9', 'tier2', 1, 0, 0, 1, 0, 3, 'active')"
            )
            con.execute(
                "INSERT INTO k_sb_subcontracting_plans (org_id, contract_id, esrs_isr_status, esrs_ssr_status, good_faith_effort_documented) VALUES (1, 201, 'overdue', 'pending', 0)"
            )
            con.execute(
                "INSERT INTO k_contract_closeout_pkg (org_id, contract_id, closeout_status, release_of_claims_signed, final_patent_dd882_filed, final_property_cleared, final_voucher_submitted, final_rates_settled, fee_holdback_dollars, open_rea_cda_claim_dollars) VALUES (1, 202, 'in_closeout', 0, 0, 0, 0, 0, 25000.0, 50000.0)"
            )
            con.execute(
                "INSERT INTO k_ma_novation_legal_holds (org_id, matter_code, matter_name, novation_pkg_complete, oci_firewall_verified, custodians_total, custodians_acked, auto_delete_suspended, spoliation_risk_flag) VALUES (1, 'NOV-01', 'Divestiture Alpha', 0, 0, 8, 4, 0, 1)"
            )
            con.execute(
                "INSERT INTO k_supply_origin_889 (org_id, contract_id, item_sku, item_name, baa_applicable, domestic_content_pct, baa_waiver_approved, ndaa_889_part_a_hit, ndaa_889_part_b_hit, specialty_metals_applicable, specialty_metals_compliant) VALUES (1, 203, 'SKU-889', 'Edge Switch', 1, 40.0, 0, 1, 1, 1, 0)"
            )
            con.execute(
                "INSERT INTO k_zero_trust_governance_programs (program_code, program_name, business_unit, framework_profile, phishing_resistant_mfa_pct, edr_enrolled_pct, encrypted_east_west_pct, funded_budget_usd, required_budget_usd, open_zt_poam_items, executive_sponsor_assigned, status) VALUES ('ZTG-01', 'FY27 ZT Program', 'Enterprise IT', 'CISA_ZTMM', 72.0, 80.0, 60.0, 500000.0, 900000.0, 5, 0, 'active')"
            )
            con.execute(
                "INSERT INTO k_ot_ics_purdue_zones (org_id, zone_code, zone_name, purdue_level, sector_profile, idmz_conduit_enforced, jump_host_mfa_enforced, safety_sis_isolated, removable_media_kiosk_enforced, direct_internet_egress_paths, unpatched_critical_ics_cves, passive_ot_sensor_pct) VALUES (1, 'PRD-01', 'Substation L1', 'L1', 'energy', 0, 0, 0, 0, 2, 4, 50.0)"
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
            assert len(grc.audit_server_ops_1525p_1625_combined_privacy_soc_infra_rollup()["findings"]) >= 5

            paths = {getattr(r, "path", "") for r in grc.router.routes}
            for s in NEW_SLUGS:
                assert f"/api/v1/compliance/{s}" in paths, f"Missing route /api/v1/compliance/{s}"
    finally:
        td.cleanup()
