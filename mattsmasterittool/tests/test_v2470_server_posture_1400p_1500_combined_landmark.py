"""Historic 1,400-Server / 1,500-Combined Enterprise Posture Landmark tests (v2470)."""
import importlib
import os
import sqlite3
import tempfile
from fastapi.testclient import TestClient

NEW_KEYS = [
    "server_ops_edr_mdm_fleet_tamper_or_fde_gap",
    "server_ops_edr_mdm_fleet_usb_or_stale_gap",
    "server_ops_k8s_nsa_cisa_priv_or_cosign_gap",
    "server_ops_k8s_nsa_cisa_ebpf_or_rbac_gap",
    "server_ops_nhi_secret_vault_static_or_leak",
    "server_ops_nhi_secret_vault_scan_or_siem_gap",
    "server_ops_saas_sspm_sso_scim_or_oauth_gap",
    "server_ops_saas_sspm_public_links_or_siem",
    "server_ops_soc_m2131_tier_or_signing_gap",
    "server_ops_soc_m2131_mttd_mttr_or_crit_unack",
    "server_ops_fedramp_conmon_poam_or_sig_chg",
    "server_ops_fedramp_conmon_oscal_or_dev_req",
    "server_ops_itgc_change_cab_sod_or_unapproved",
    "server_ops_itgc_change_cab_freeze_or_provenance",
    "server_ops_bcp_coop_rto_rpo_or_exercise_fail",
    "server_ops_bcp_coop_bia_or_alt_site_gap",
    "server_ops_cyber_inc_dibnet_cert_or_media",
    "server_ops_tprm_vendor_soc2_dpa_or_crit",
    "server_ops_sam_entitlement_overdeployed_or_audit",
    "server_ops_falcon_host_uncontained_vulns",
    "server_ops_fim_host_silent_or_no_files",
    "server_ops_agent_script_job_unapproved_or_failed",
    "server_ops_api_token_wildcard_or_no_ip_allow",
    "server_ops_mcp_inbound_token_unexpiring_or_broad",
    "server_ops_1400p_1500_combined_landmark_rollup",
]
NEW_SLUGS = [k.replace("_", "-") + "-audit" for k in NEW_KEYS]


def test_v2470_server_posture_1400p_1500_combined_landmark():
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
            # Seed live operational defects across all 14 tables
            con.execute(
                "INSERT INTO k_endpoint_edr_mdm_fleets (org_id, fleet_code, fleet_name, os_family, status, total_endpoints, edr_active_pct, edr_tamper_protection_enabled, fde_fips_encrypted_pct, critical_os_patch_sla_met, stale_checkin_endpoints, usb_removable_media_blocked) VALUES (1, 'FLT-01', 'Corp Linux Fleet', 'linux', 'active', 120, 88.0, 0, 91.0, 0, 4, 0)"
            )
            con.execute(
                "INSERT INTO k_k8s_nsa_cisa_clusters (org_id, cluster_code, cluster_name, status, cosign_admission_blocking, privileged_pods_count, etcd_kms_encrypted, runtime_ebpf_falco_enabled, rbac_cluster_admin_bindings, open_crit_high_image_cves) VALUES (1, 'K8S-01', 'Prod Mesh', 'active', 0, 3, 0, 0, 5, 7)"
            )
            con.execute(
                "INSERT INTO k_nhi_secret_vault_domains (org_id, domain_code, domain_name, status, static_secrets_over_90d, orphan_unowned_nhi_count, git_precommit_secret_scan_enabled, open_leaked_secret_alerts, vault_audit_siem_stream_enabled, auto_rotation_enabled) VALUES (1, 'NHI-01', 'CI Service Tokens', 'active', 9, 4, 0, 2, 0, 0)"
            )
            con.execute(
                "INSERT INTO k_saas_sspm_tenants (org_id, tenant_code, saas_app_name, status, sso_mfa_enforced, scim_auto_deprov, high_risk_oauth_grants, public_anonymous_share_links, stale_admin_accounts, audit_log_siem_streaming) VALUES (1, 'SAAS-01', 'CollabSuite', 'active', 0, 0, 6, 12, 3, 0)"
            )
            con.execute(
                "INSERT INTO k_soc_siem_m2131_programs (org_id, program_code, program_name, status, active_retention_months, cold_retention_months, tamper_evident_signing, mttd_target_minutes, mttd_actual_minutes, mttr_target_minutes, mttr_actual_minutes, open_crit_unacknowledged) VALUES (1, 'SOC-01', 'Enterprise SIEM', 'active', 6, 12, 0, 15, 42, 60, 110, 2)"
            )
            con.execute(
                "INSERT INTO k_fedramp_conmon_packages (org_id, package_code, cso_name, status, overdue_high_poam_30d, overdue_moderate_poam_90d, unapproved_significant_changes, expired_deviation_requests, oscal_ssp_current) VALUES (1, 'FR-01', 'CloudOps Moderate', 'active', 2, 3, 1, 1, 0)"
            )
            con.execute(
                "INSERT INTO k_itgc_change_cab_systems (org_id, system_code, system_name, dev_prod_sod_enforced, unapproved_prod_changes, emergency_retro_review_missing, test_rollback_evidence_pct, freeze_window_enforced, signed_release_provenance) VALUES (1, 'CAB-01', 'ERP Core', 0, 2, 1, 80.0, 0, 0)"
            )
            con.execute(
                "INSERT INTO k_bcp_coop_plans (org_id, plan_code, plan_name, bia_current, target_rto_hours, tested_rto_hours, target_rpo_hours, tested_rpo_hours, exercise_passed, alternate_site_ready, comms_tree_tested) VALUES (1, 'BCP-01', 'Core Payroll', 0, 4.0, 9.5, 1.0, 3.0, 0, 0, 0)"
            )
            con.execute(
                "INSERT INTO k_cyber_incident_reports (org_id, incident_code, title, regime, severity, detected_at, cui_involved, dibnet_medium_assurance_cert_valid, forensic_media_preserved_days, dc3_malware_submitted) VALUES (1, 'CIR-01', 'Suspected CUI Exfil', 'dfars_7012', 'high', '2026-12-25T00:00:00Z', 1, 0, 30, 0)"
            )
            con.execute(
                "INSERT INTO k_tprm_vendor_risk_assessments (org_id, vendor_code, vendor_name, dpa_baa_executed, fourth_party_single_region_risk, open_critical_findings) VALUES (1, 'VND-01', 'Acme Cloud Host', 0, 1, 2)"
            )
            con.execute(
                "INSERT INTO k_sam_license_entitlements (org_id, entitlement_code, vendor_name, entitled_units, deployed_units, vendor_audit_notice, sbom_license_verified) VALUES (1, 'SAM-01', 'DBSuite', 50, 64, 1, 0)"
            )
            con.execute(
                "INSERT INTO falcon_hosts (org_id, device_id, hostname, containment_status, spotlight_vulns, synced_at) VALUES (1, 'dev-192-0-2-10', 'srv-app-01', 'normal', 4, '2026-12-25T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO fim_hosts (name, os, files, silent_alerted) VALUES ('srv-db-01', 'linux', 0, 1)"
            )
            con.execute(
                "INSERT INTO agent_script_jobs (org_id, asset_id, script_id, script_slug, script_name, platform, risk_tier, script_sha256, script_body, status, requested_by, requested_ts, approved_by, exit_code) VALUES (1, 1, 1, 'rotate-cert', 'Rotate Cert', 'linux', 'critical', 'deadbeef', 'echo ok', 'failed', 'svc-ops', '2026-12-25T00:00:00Z', '', 2)"
            )
            con.execute(
                "INSERT INTO api_tokens (token_hash, client_id, org_id, scopes, name, allow_ips, revoked) VALUES ('tokhash1400', 'svc-ops', 1, 'admin:*', 'Broad Token', '', 0)"
            )
            con.execute(
                "INSERT INTO mcp_inbound_tokens (org_id, label, token_prefix, token_hash, scopes, revoked, expires_at) VALUES (1, 'Ops MCP', 'mcp_01', 'mcphash1400', 'read:*', 0, '')"
            )
            con.commit()
            con.close()

            rollup = grc.audit_enterprise_server_posture()
            assert rollup["summary"]["pillars_total"] == 1600
            assert rollup["summary"]["pillars_total"] + 100 == 1700
            assert len(rollup["pillars"]) == 1600
            pillar_map = {p["key"]: p for p in rollup["pillars"]}
            for k in NEW_KEYS:
                assert k in pillar_map, f"Missing pillar {k}"
                res = getattr(grc, f"audit_{k}")()
                assert len(res["findings"]) >= 1, f"Expected >=1 finding for {k}"

            assert len(grc.audit_server_ops_1400p_1500_combined_landmark_rollup()["findings"]) >= 5

            routes = {getattr(r, "path", "") for r in grc.router.routes}
            for slug in NEW_SLUGS:
                assert f"/api/v1/compliance/{slug}" in routes
    finally:
        td.cleanup()
