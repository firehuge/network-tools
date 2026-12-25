"""HISTORIC 1,500-Server / 1,600-Combined Landmark Posture tests (v2510)."""
import importlib
import os
import sqlite3
import tempfile
from fastapi.testclient import TestClient

NEW_KEYS = [
    "server_ops_zta_ztmm_mfa_edr_or_mtls",
    "server_ops_zta_ztmm_microseg_ttl_or_exceptions",
    "server_ops_ransomware_cleanroom_worm_or_32110",
    "server_ops_ransomware_cleanroom_scan_tier0_rto",
    "server_ops_pki_hsm_fips_weak_crypto_or_rotation",
    "server_ops_pki_hsm_overdue_quorum_or_pqc",
    "server_ops_ot_ics_iec62443_dmz_diode_or_sis",
    "server_ops_ot_ics_iec62443_kiosk_ids_or_kev",
    "server_ops_pci_v4_p2pe_cde_or_asv",
    "server_ops_pci_v4_script_tamper_mfa_qsa",
    "server_ops_swift_cscf_zone_mfa_or_hsm",
    "server_ops_swift_cscf_controls_mx_or_anomaly",
    "server_ops_sox_itgc_sod_cab_or_revocation",
    "server_ops_sox_itgc_mw_sd_or_unapproved_chg",
    "server_ops_sec_cyber_8k_materiality_or_item106",
    "server_ops_sbom_eo14028_kev_vex_or_signature",
    "server_ops_ssdf_slsa_sbom_signing_or_sast",
    "server_ops_nis2_ukcaf_csirt_art21_or_mfa",
    "server_ops_tisax_vda_csms_iso21434_or_r155",
    "server_ops_nispom_fcl_fso_kmp_or_ul2050",
    "server_ops_nispom_fcl_badges_visitors_briefing",
    "server_ops_workforce_8140_cert_cpe_or_bench",
    "server_ops_sovereign_cloud_us_admin_hsm_egress",
    "server_ops_vdp_pentest_rfc9116_retest_or_kev",
    "server_ops_1500p_1600_combined_landmark_rollup",
]
NEW_SLUGS = [k.replace("_", "-") + "-audit" for k in NEW_KEYS]


def test_v2510_server_posture_1500p_1600_combined_landmark():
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
                "INSERT INTO k_zta_cisa_ztmm_enclaves (org_id, enclave_code, enclave_name, phishing_resistant_mfa_pct, device_edr_attestation_pct, east_west_microseg_pct, tls13_mtls_enforced, token_max_ttl_minutes, open_implicit_trust_exceptions, status) VALUES (1, 'ZTA-01', 'Core Enclave', 60.0, 70.0, 45.0, 0, 240, 3, 'active')"
            )
            con.execute(
                "INSERT INTO k_ransomware_cleanroom_vaults (org_id, vault_code, vault_name, status, immutable_worm_vault_enabled, rule_32110_verified, backup_plane_isolated_mfa, pre_restore_malware_scan_enabled, ad_tier0_restore_tested, target_rto_hours, measured_cleanroom_rto_hours) VALUES (1, 'CLN-01', 'Tier0 Vault', 'active', 0, 0, 0, 0, 0, 4.0, 12.0)"
            )
            con.execute(
                "INSERT INTO k_pki_kms_hsm_keystores (org_id, keystore_code, keystore_name, hsm_fips_backed, weak_crypto_keys_count, auto_rotation_enforced, overdue_rotation_keys_count, quorum_key_ceremony, pqc_roadmap_filed) VALUES (1, 'HSM-01', 'Root KMS', 0, 2, 0, 3, 0, 0)"
            )
            con.execute(
                "INSERT INTO k_ot_ics_iec62443_zones (org_id, zone_code, zone_name, esp_dmz_enforced, data_diode_unidirectional, sis_physically_isolated, tca_usb_scan_kiosk_enforced, vendor_remote_mfa_recorded, ot_passive_ids_enabled, unpatched_kev_ot_assets, status) VALUES (1, 'OT-01', 'Plant Floor L2', 0, 0, 0, 0, 0, 0, 4, 'active')"
            )
            con.execute(
                "INSERT INTO k_pci_dss_v4_environments (org_id, env_code, env_name, pan_tokenized_or_p2pe, cde_segmented_verified, asv_scan_passed, req_6_4_3_script_inventory, req_11_6_1_tamper_monitor, mfa_all_cde_access, open_qsa_remediation_items, status) VALUES (1, 'PCI-01', 'Cardholder CDE', 0, 0, 0, 0, 0, 0, 2, 'fail')"
            )
            con.execute(
                "INSERT INTO k_swift_cscf_payment_entities (org_id, bic_code, entity_name, independent_assessor_verified, mandatory_controls_total, mandatory_controls_met, secure_zone_isolated, operator_mfa_enforced, hsm_pki_token_verified, iso20022_mx_migrated, anomaly_payment_controls_active) VALUES (1, 'EXMPUS33', 'Treasury Hub', 0, 25, 19, 0, 0, 0, 0, 0)"
            )
            con.execute(
                "INSERT INTO k_sox_itgc_financial_apps (org_id, app_code, app_name, app_tier, deployment_model, sod_enforced, change_approval_ticket_enforced, terminated_user_24h_revoked, privileged_session_logged, open_material_weaknesses, open_significant_deficiencies, unapproved_prod_changes, itgc_key_controls_effective_pct) VALUES (1, 'ERP-01', 'General Ledger', 'tier1', 'saas', 0, 0, 0, 0, 1, 2, 3, 78.0)"
            )
            con.execute(
                "INSERT INTO k_sec_cyber_disclosure_programs (org_id, registrant_code, entity_name, disclosure_committee_active, materiality_rubric_approved, open_material_incidents_unfiled, item106_10k_ready, vendor_materiality_sla_gaps) VALUES (1, 'SEC-01', 'Public HoldCo', 0, 0, 1, 0, 2)"
            )
            con.execute(
                "INSERT INTO k_sbom_software_attestations (artifact_code, product_name, vendor_name, release_version, kev_vuln_count, vex_statement_present, eo14028_attestation_signed, artifact_signature_verified, ssdf_poam_open_count, status) VALUES ('SBOM-01', 'Core Runtime', 'ExampleSoft', '2.1.0', 2, 0, 0, 0, 3, 'active')"
            )
            con.execute(
                "INSERT INTO k_ssdf_slsa_release_pipelines (org_id, pipeline_code, pipeline_name, sbom_cyclonedx_spdx_archived, slsa_level, artifact_signing_enforced, deps_hash_pinned, open_crit_high_sca_cves, ci_secrets_sast_blocking) VALUES (1, 'PIPE-01', 'Prod Build CI', 0, 1, 0, 0, 5, 0)"
            )
            con.execute(
                "INSERT INTO k_nis2_ukcaf_entities (org_id, entity_code, entity_name, csirt_registered, art21_measures_implemented, crypto_mfa_enforced, open_supervisory_findings) VALUES (1, 'NIS2-01', 'EU Grid Ops', 0, 6, 0, 2)"
            )
            con.execute(
                "INSERT INTO k_tisax_vda_csms_suppliers (org_id, supplier_code, supplier_name, prototype_protection_required, prototype_protection_verified, iso21434_csms_certified, unece_r155_r156_compliant, open_major_nonconformities) VALUES (1, 'TISAX-01', 'ECU Supplier', 1, 0, 0, 0, 2)"
            )
            con.execute(
                "INSERT INTO k_nispom_fcl_facilities (facility_code, facility_name, cage_code, facility_type, clearance_level, fso_certified, kmp_vetted_complete, ul2050_alarm_certified, terminated_badge_overdue_count, unescorted_visitor_exceptions, nsa_epl_media_destruction_verified, annual_security_briefing_pct, status) VALUES ('FCL-01', 'Cleared Annex', '1ABC2', 'scif', 'TS', 0, 0, 0, 2, 1, 0, 82.0, 'active')"
            )
            con.execute(
                "INSERT INTO k_workforce_8140_assignments (assignment_code, role_title, personnel_handle, work_role_code, proficiency_level, is_key_personnel, co_substitution_approved, required_cert_name, cert_held, cpe_credits_completed, cpe_credits_required, backup_bench_count, status) VALUES ('WF-01', 'Cyber Analyst', 'svc-ops', 'PR-CDA-001', 'intermediate', 1, 0, 'Sec+', 0, 12, 40, 0, 'active')"
            )
            con.execute(
                "INSERT INTO k_sovereign_cloud_enclaves (enclave_code, enclave_name, cloud_provider, region_code, impact_level, sovereign_partition_verified, us_person_admin_only, byok_fips140_3_hsm, dod_cap_egress_enforced, unapproved_cross_region_flows, status) VALUES ('SOV-01', 'GovCloud IL5', 'aws_gov', 'us-gov-west-1', 'IL5', 0, 0, 0, 0, 2, 'active')"
            )
            con.execute(
                "INSERT INTO k_vdp_pentest_programs (org_id, program_code, program_name, security_txt_rfc9116_valid, safe_harbor_published, overdue_crit_high_vulns, retest_verified, kev_escalation_ready) VALUES (1, 'VDP-01', 'Public VDP', 0, 0, 3, 0, 0)"
            )
            con.commit()
            con.close()

            rollup = grc.audit_enterprise_server_posture()
            assert rollup["summary"]["pillars_total"] == 1525
            assert rollup["summary"]["pillars_total"] + 100 == 1625
            assert len(rollup["pillars"]) == 1525
            by_key = {p["key"]: p for p in rollup["pillars"]}
            for k in NEW_KEYS:
                assert k in by_key, f"Missing landmark pillar {k}"
                res = getattr(grc, f"audit_{k}")()
                assert len(res["findings"]) >= 1, f"Expected finding for {k}"
            assert len(grc.audit_server_ops_1500p_1600_combined_landmark_rollup()["findings"]) >= 6

            paths = {getattr(r, "path", "") for r in grc.router.routes}
            for s in NEW_SLUGS:
                assert f"/api/v1/compliance/{s}" in paths, f"Missing FastAPI route /api/v1/compliance/{s}"
    finally:
        td.cleanup()
