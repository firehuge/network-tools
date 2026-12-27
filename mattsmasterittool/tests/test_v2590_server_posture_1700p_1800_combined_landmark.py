"""HISTORIC 1,700-Server / 1,800-Combined Posture Landmark tests (v2590, pillars 1676-1700)."""
import collections
import importlib
import os
import re
import shutil
import sqlite3
import tempfile
from pathlib import Path
from fastapi.testclient import TestClient

NEW_KEYS = [
    "server_ops_govcon_ethics_pia_controls",
    "server_ops_govcon_ctip_trafficking_plan",
    "server_ops_govcon_wawf_prompt_pay_invoice",
    "server_ops_govcon_bid_protest_cica_record",
    "server_ops_govcon_lof_burn_ceiling_notice",
    "server_ops_govcon_ethics_oig_or_high_val",
    "server_ops_govcon_ctip_high_val_subk_cert",
    "server_ops_govcon_wawf_overdue_interest",
    "server_ops_govcon_lof_pop_or_runway_stall",
    "server_ops_iso27001_soc2_surveillance_bridge",
    "server_ops_fedramp_conmon_3pao_sponsor_gap",
    "server_ops_privacy_sys_transfer_sorn_dpo",
    "server_ops_cjis_irs1075_stateramp_due",
    "server_ops_zta_cisa_ztmm_five_pillar_stage",
    "server_ops_esg_far23_epeat_assurance_due",
    "server_ops_sam_license_ea_renewal_owner",
    "server_ops_servicenow_connector_health_poll",
    "server_ops_linux_evid_signoff_ai_verdict",
    "server_ops_cfg_export_dest_tls_or_secrets",
    "server_ops_policy_diff_risk_or_exposure",
    "server_ops_agent_script_job_approval_exec",
    "server_ops_risk_waiver_justif_poam_decision",
    "server_ops_container_probes_sbom_priv_root",
    "server_ops_net_intel_perimeter_fed_ready",
    "server_ops_1700p_1800_combined_landmark_rollup",
]


def test_v2590_1700p_1800_combined_landmark_and_full_table_coverage():
    td = tempfile.mkdtemp(prefix="mmit_v2590_")
    try:
        db_file = os.path.join(td, "itops.db")
        os.environ["ITOPS_DB"] = db_file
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

        with TestClient(main_mod.app):
            # 1. Verify 100% non-FTS5 operational table coverage in app/p4/grc.py
            grc_text = Path("app/p4/grc.py").read_text()
            toks = collections.Counter(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", grc_text))
            conn = sqlite3.connect(db_file)
            try:
                tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
                unref_non_fts = [t for t in tables if toks[t] == 0 and not t.startswith("ocr_fts")]
                assert unref_non_fts == [], f"Unexpected unreferenced operational tables: {unref_non_fts}"

                # 2. Clean-state PASS across all 25 new pillars
                rep_clean = grc.audit_enterprise_server_posture(top_n=10)
                assert rep_clean["summary"]["pillars_total"] == 1700
                assert rep_clean["summary"]["pillars_total"] + 100 == 1800
                clean_by_key = {p["key"]: p for p in rep_clean["pillars"]}
                for k in NEW_KEYS:
                    assert k in clean_by_key, f"Missing pillar {k}"
                    assert clean_by_key[k]["score"] == 100, f"{k} clean score={clean_by_key[k]['score']}"

                # 3. Seed failing records across all 5 newly wired GovCon tables + 15 operational tables
                conn.execute("""
                    INSERT INTO k_govcon_ethics_pia_programs
                        (org_id, program_code, contract_number, business_unit, program_scope, contract_value_usd,
                         code_of_ethics_active, ethics_training_due_date, whistleblower_hotline_active,
                         credible_violation_pending, oig_disclosure_filed, anti_kickback_controls_ok,
                         pia_firewall_verified, subcontractor_flowdown_ok, ethics_officer_owner)
                    VALUES (1, 'ETH-001', 'GS-00F-0001', '', '', 8500000.0, 0, '', 0, 1, 0, 0, 0, 0, '')
                """)
                conn.execute("""
                    INSERT INTO k_govcon_ctip_compliance_plans
                        (org_id, plan_code, contract_number, program_name, performance_scope, contract_value_usd,
                         compliance_plan_posted, annual_cert_due_date, zero_recruitment_fee_verified,
                         employee_rights_notice_posted, housing_transport_compliant, subcontractor_ctip_cert_ok,
                         credible_incident_unreported, compliance_owner)
                    VALUES (1, 'CTIP-001', 'GS-00F-0002', 'Field Ops', 'OCONUS', 950000.0, 0, '', 0, 0, 0, 0, 1, '')
                """)
                conn.execute("""
                    INSERT INTO k_govcon_wawf_prompt_pay_invoices
                        (org_id, invoice_code, contract_number, clin_acrn_ref, invoice_type, invoice_amount_usd,
                         wawf_electronic_submitted, proper_invoice_fields_ok, clin_acrn_funding_matched,
                         dd250_acceptance_signed, payment_due_date, paid_flag, interest_rate_annual_pct, billing_owner)
                    VALUES (1, 'WAWF-001', 'W911-0003', '', '', 45000.0, 0, 0, 0, 0, '2025-01-15', 0, 0.0, '')
                """)
                conn.execute("""
                    INSERT INTO k_govcon_bid_protest_cases
                        (org_id, case_code, solicitation_number, program_name, protest_forum, role_side,
                         contract_value_usd, debrief_requested_timely, cica_stay_deadline_date, cica_stay_active,
                         protective_order_counsel_ready, admin_record_preserved, corrective_action_open,
                         case_closed, capture_legal_owner)
                    VALUES (1, 'PRT-001', 'SOL-2026-01', 'NetMod', 'GAO', 'protester', 12000000.0, 0, '2025-06-01', 0, 0, 0, 1, 0, '')
                """)
                conn.execute("""
                    INSERT INTO k_govcon_lof_burn_rate_watches
                        (org_id, watch_code, contract_number, program_name, funding_type, funded_ceiling_usd,
                         cumulative_cost_usd, monthly_burn_usd, notification_threshold_pct, co_notice_sent,
                         incremental_mod_pending, at_risk_work_authorized, pop_end_date, program_finance_owner)
                    VALUES (1, 'LOF-001', 'FA87-0004', 'CyberOps', 'CPFF', 1000000.0, 880000.0, 100000.0, 75.0, 0, 1, 1, '2025-03-01', '')
                """)
                conn.execute("""
                    INSERT INTO k_iso27001_soc2_isms_programs
                        (org_id, program_code, program_name, certification_body, certificate_id, next_surveillance_due, soa_version, isms_owner)
                    VALUES (1, 'ISMS-001', 'Core ISMS', '', '', '2025-01-01', '', '')
                """)
                conn.execute("""
                    INSERT INTO k_fedramp_conmon_packages
                        (org_id, package_code, cso_name, authorization_type, sponsoring_agency, assessor_3pao,
                         last_monthly_conmon_date, last_annual_3pao_date, owner_team, in_scope_assets)
                    VALUES (1, 'FRP-001', 'GovCloud CSO', '', '', '', '', '', '', 0)
                """)
                conn.execute("""
                    INSERT INTO k_privacy_data_systems
                        (org_id, system_code, system_name, cross_border_transfer, transfer_mechanism,
                         pia_required, pia_status, pia_review_due, sorn_required, sorn_id, dpo_owner)
                    VALUES (1, 'PRV-001', 'HR Portal', 1, '', 1, 'draft', '2025-01-01', 1, '', '')
                """)
                conn.execute("""
                    INSERT INTO k_cjis_irs1075_stateramp_enclaves
                        (org_id, enclave_code, enclave_name, cjis_next_audit_due, irs1075_handles_fti,
                         irs1075_ssr_submitted_date, stateramp_impact_level, stateramp_last_conmon_date, enclave_owner)
                    VALUES (1, 'CJS-001', 'Public Safety Enclave', '2025-01-01', 1, '', 'Moderate', '', '')
                """)
                conn.execute("""
                    INSERT INTO k_zta_cisa_ztmm_enclaves
                        (org_id, enclave_code, enclave_name, enclave_owner, identity_stage, devices_stage,
                         networks_stage, apps_workloads_stage, data_stage, data_at_rest_encrypted_pct, last_zt_assessment_date)
                    VALUES (1, 'ZTA-001', 'Legacy Core', '', 'traditional', 'traditional', 'traditional', 'traditional', 'traditional', 60.0, '')
                """)
                conn.execute("""
                    INSERT INTO k_esg_sustainability_records
                        (org_id, program_code, program_name, reporting_regime, far23_clause_applicable,
                         epeat_compliant_pct, renewable_energy_pct, assurance_due_date, sustainability_owner)
                    VALUES (1, 'ESG-001', 'DC Ops', '', 1, 50.0, 10.0, '2025-01-01', '')
                """)
                conn.execute("""
                    INSERT INTO k_sam_license_entitlements
                        (org_id, entitlement_code, vendor_name, product_suite, deployed_units,
                         unit_annual_cost_usd, ea_renewal_date, sam_owner)
                    VALUES (1, 'SAM-001', 'ExampleSoft', '', 25, 0.0, '2025-01-01', '')
                """)
                conn.execute("""
                    INSERT INTO sn_connections
                        (scope_key, org_id, enabled, instance_url, incidents_on, assignment_group, changes_on, cmdb_class, poll_minutes, last_test_ok, last_poll_ts)
                    VALUES ('sn-default', 1, 1, 'https://example.service-now.com', 1, '', 1, '', 0, 0, '')
                """)
                conn.execute("""
                    INSERT INTO linux_evid_results
                        (asset_id, rule, verdict, ai_verdict, ai_model, signoff_state)
                    VALUES (1, 'CIS-5.2.1', 'fail', 'fail', '', 'pending')
                """)
                conn.execute("""
                    INSERT INTO cfg_export_dests
                        (label, kind, enabled, host, tls_mode, tls_verify, include_secrets, sched_enabled, sched_last, last_test_ok)
                    VALUES ('export-1', 'sftp', 1, '192.0.2.50', 'plain', 0, 1, 1, '', 0)
                """)
                conn.execute("""
                    INSERT INTO policy_diff_runs
                        (run_id, org_id, device_name, verdict, baseline_risk_score, candidate_risk_score,
                         new_exposures_count, new_regressions_count, created_at)
                    VALUES ('diff-001', 1, 'edge-fw-01', 'fail', 20, 45, 2, 1, '2026-12-27T00:00:00Z')
                """)
                conn.execute("""
                    INSERT INTO agent_script_jobs
                        (org_id, asset_id, script_id, script_slug, script_name, risk_tier, script_sha256,
                         script_body, status, requested_by, requested_ts, dispatched_ts, exit_code, signature)
                    VALUES (1, 1, 1, 'patch-kernel', 'Patch Kernel', 'high', 'deadbeef', 'echo ok', 'failed',
                            'svc-ops', '2026-12-27T00:00:00Z', '2026-12-27T00:01:00Z', 1, '')
                """)
                conn.execute("""
                    INSERT INTO risk_waivers
                        (org_id, waiver_code, title, policy_or_control_ref, scope_assets, risk_severity,
                         business_justification, compensating_controls, expires_at, status, requested_at, updated_at)
                    VALUES (1, 'WVR-001', 'Legacy TLS Exception', 'SC-8', '', 'high', '', 'VLAN isolation',
                            '2027-06-01', 'approved', '2026-12-27T00:00:00Z', '2026-12-27T00:00:00Z')
                """)
                conn.execute("""
                    INSERT INTO container_workloads
                        (tenant_id, cluster_name, namespace, pod_name, container_name, image, state,
                         privileged, run_as_root, health_probes_json, sbom_summary_json, findings_count, last_seen, updated_at)
                    VALUES (1, 'prod-k8s', 'default', 'api-pod-1', 'api', 'example/api:1.0', 'running',
                            1, 1, '', '', 3, '2026-12-27T00:00:00Z', '2026-12-27T00:00:00Z')
                """)
                conn.execute("""
                    INSERT INTO net_intel_perimeter_audit_cache
                        (domain, resolved_ip, domain_score, tls_score, http_score, overall_score,
                         bod_18_01_compliant, nist_800_52_compliant, owasp_baseline_pass, federal_ready, checked_at)
                    VALUES ('edge.example.invalid', '198.51.100.10', 55, 60, 50, 55, 0, 0, 0, 0, '2026-12-27T00:00:00Z')
                """)
                conn.commit()
            finally:
                conn.close()

            # 4. Verify all 25 new pillars detect seeded failures and all 25 routes exist
            rep = grc.audit_enterprise_server_posture(top_n=10)
            assert rep["summary"]["pillars_total"] == 1700
            assert rep["summary"]["pillars_total"] + 100 == 1800
            by_key = {p["key"]: p for p in rep["pillars"]}
            route_paths = {getattr(rt, "path", "") for rt in grc.router.routes}
            for k in NEW_KEYS:
                p = by_key[k]
                assert p["score"] < 100, f"{k} missed seeded failure (score={p['score']})"
                assert p["endpoint"] in route_paths, f"Missing route {p['endpoint']}"
    finally:
        shutil.rmtree(td, ignore_errors=True)
