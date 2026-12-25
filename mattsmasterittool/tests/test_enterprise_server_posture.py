"""Tests for Unified 80-Pillar Enterprise Server & Compliance Executive Posture Scorecard."""
import os
import tempfile


def test_enterprise_server_posture_aggregates_all_12_pillars_and_markdown(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_file = os.path.join(td, "itops_posture.db")
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setenv("DATA_DIR", td)

        from app import db as dbmod
        from app.p4 import grc

        monkeypatch.setattr(dbmod, "DB_PATH", db_file)
        dbmod.init()

        rep = grc.audit_enterprise_server_posture(top_n=10)
        assert rep["summary"]["pillars_total"] >= 80
        assert len(rep["pillars"]) >= 80
        assert 0 <= rep["summary"]["overall_score"] <= 100
        assert rep["summary"]["overall_grade"] in ("A", "B", "C", "D", "F")
        keys = {p["key"] for p in rep["pillars"]}
        assert {
            "fleet_drift",
            "pki_tls",
            "containers_800190",
            "zero_trust_identity",
            "change_control",
            "incident_vuln_sla",
            "vendor_scrm",
            "audit_log_retention",
            "crypto_posture",
            "dr_readiness",
            "os_hardening",
            "access_review_policy",
            "software_license_cmdb",
            "dcim_physical_power",
            "fim_hostfw_patching",
            "monitoring_availability",
            "pam_waiver_poam",
            "privacy_training_ato",
            "endpoint_agent_hygiene",
            "api_token_webhook",
            "cloud_posture_evidence",
            "acr_cert_automation",
            "vuln_scan_hostkey",
            "tenancy_rbac_isolation",
            "sbom_supply_chain_provenance",
            "backup_restore_resilience",
            "mfa_passkey_session",
            "ir_runbook_readiness",
            "password_policy_hygiene",
            "siem_syslog_forwarding",
            "encryption_at_rest_custody",
            "ntp_time_sync_integrity",
            "agent_update_integrity",
            "self_backup_resilience",
            "kev_patch_sla_compliance",
            "inbound_webhook_security",
            "service_dependency_spof",
            "ad_directory_hygiene",
            "sso_federation_security",
            "eol_lifecycle_risk",
            "ai_egress_governance",
            "pii_dlp_guardrail",
            "export_control_itar_ear",
            "service_restarter_sod",
            "threat_intel_ioc_hygiene",
            "dfars_cui_reporting",
            "agent_script_guard",
            "bod2602_edge_eos",
            "cmmc_sprs_readiness",
            "bod2604_ssvc_sla",
            "fedramp_conmon_cadence",
            "disa_stig_cat1_hygiene",
            "pia_sorn_privacy",
            "dr_tabletop_cadence",
            "ssp_ato_freshness",
            "mcp_tool_governance",
            "quarterly_access_review_sod",
            "config_baseline_drift",
            "security_awareness_training",
            "risk_waiver_expiry_sod",
            "esign_approval_integrity",
            "audit_bundle_freshness",
            "audit_pbc_readiness",
            "evidence_vault_custody",
            "host_port_exposure",
            "cert_ct_radar_hygiene",
            "agency_checklist_compliance",
            "cmdb_sync_integrity",
            "chatops_itsm_delivery",
            "vendor_risk_attestation",
            "agent_telemetry_hygiene",
            "servicenow_cmdb_itsm_sync",
            "supply_chain_ndaa_taa",
            "statuspage_sla_incident_comms",
            "config_export_backup_hygiene",
            "ai_model_eval_guardrails",
            "server_catalog_provisioning",
            "snmp_trap_ingestion_security",
            "change_freeze_cab_discipline",
            "cis_controls_v8_rollup",
            "backup_job_health",
            "cfg_change_integrity",
            "server_cert_watch",
            "server_service_watch",
            "server_syslog_hygiene",
            "auto_evidence_freshness",
            "offbox_config_replication",
            "cis_manual_attestation_hygiene",
            "workload_segmentation_matrix",
            "infra_topology_integrity",
        "audit_log_chain",
        "cert_auto_lifecycle",
        "container_workload_security",
        "dcim_pdu_telemetry",
        "enterprise_connector_health",
        "aws_posture_hygiene",
        "multicloud_posture_hygiene",
        "evidence_package_custody",
        "integrations_hub_health",
        "monitoring_suppression_hygiene",
        "hardening_profile_drift",
        "problem_rca_hygiene",
        "oncall_escalation_readiness",
        "scheduled_report_delivery",
        "webauthn_fido2_hygiene",
        "user_session_hygiene",
        "password_reset_token_hygiene",
        "oidc_mtls_binding_hygiene",
        "itsm_jira_pd_sync",
        "infra_config_drift",
        "netbox_sync_hygiene",
        "sam_license_compliance",
        "iso20k_service_readiness",
        "path_trace_spof_resilience",
        "infra_patch_plan_hygiene",
        "api_write_toggle_hygiene",
        "asset_property_custody",
        "poam_dr_plan_currency",
        "ipam_dhcp_dns_hygiene",
        "background_job_reliability",
        } == keys

        md = grc._enterprise_server_posture_markdown(rep)
        assert "80-Pillar Enterprise Server & Compliance Executive Posture Scorecard" in md
        assert "## Pillar Scorecard" in md
        assert "## Top Prioritized Remediation Actions" in md
