"""1,675-Server / 1,775-Combined IPsec, PIA, OSCAL, NetIntel & DFARS 7012 tests (v2580)."""
import importlib
import os
import shutil
import sqlite3
import tempfile
from fastapi.testclient import TestClient

NEW_KEYS = [
    "server_ops_ipsec_weak_ike_pfs_or_dpd",
    "server_ops_ipsec_unmonitored_or_down_status",
    "server_ops_bd_opps_capture_mgr_or_solicitation",
    "server_ops_pia_authority_disposal_or_mitigation",
    "server_ops_intel_awards_uei_piid_or_psc_gap",
    "server_ops_meraki_connector_health_or_baseline",
    "server_ops_chatops_target_health_or_egress",
    "server_ops_fin_requests_export_or_scrm_flag",
    "server_ops_fin_req_lines_origin_or_support",
    "server_ops_iface_stats_errors_discards_util",
    "server_ops_jira_pagerduty_connector_health",
    "server_ops_oscal_ar_diff_newly_failing",
    "server_ops_fortigate_patch_tls_or_error",
    "server_ops_net_intel_domain_bod1801_dnssec",
    "server_ops_net_intel_http_headers_owasp",
    "server_ops_cfg_backup_copies_unverified",
    "server_ops_log_rules_misconfigured_enabled",
    "server_ops_meraki_devices_eox_or_offline",
    "server_ops_netbox_connector_tls_or_health",
    "server_ops_ocr_results_failed_or_pii_leak",
    "server_ops_training_low_score_or_no_cert",
    "server_ops_crosswalk_attest_unhashed_or_anon",
    "server_ops_crypto_rotation_failed_or_stuck",
    "server_ops_dfars_7012_cui_dibnet_or_malware",
    "server_ops_1675p_1775_combined_ipsec_pia_oscal_netintel_dfars_rollup",
]


def test_v2580_server_posture_1675p_deep_cloud_infra_secops_govcon():
    td = tempfile.mkdtemp(prefix="mmit_v2580_")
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
                conn.execute("INSERT OR REPLACE INTO ipsec_tunnels (org_id, name, ike_version, phase2_pfs, dpd, auth_method, peer_ip) VALUES (?, ?, ?, ?, ?, ?, ?)", (1, 'TUN-1651', 'ikev1', 'none', 0, 'psk', '198.51.100.10'))
                conn.execute("INSERT OR REPLACE INTO ipsec_tunnels (org_id, name, monitor, monitor_status, last_checked, peer_ip) VALUES (?, ?, ?, ?, ?, ?)", (1, 'TUN-1652', 0, 'down', '', '198.51.100.11'))
                conn.execute("INSERT OR REPLACE INTO bd_opps (org_id, number, name, archived, capture_mgr, solicitation_no, pwin_model, naics) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (1, 'OPP-1653', 'Federal Zero Trust', 0, '', '', '', ''))
                conn.execute("INSERT OR REPLACE INTO pia_records (org_id, pia_code, system_name, data_classes, lawful_authority, disposal_method, retention_days, third_party_sharing, mitigations, next_review_due, submitted_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'PIA-1654', 'HR Benefits Portal', 'PII', '', '', 0, 1, '', '2027-01-01', '2026-12-01', '2026-12-01'))
                conn.execute("INSERT OR REPLACE INTO intel_awards (org_id, award_id, piid, recipient_uei, psc, as_of_date) VALUES (?, ?, ?, ?, ?, ?)", (1, 'AWD-1655', '', '', '', ''))
                conn.execute("INSERT OR REPLACE INTO mk_connections (scope_key, org_id, enabled, last_test_ok, baseline_done, webhook_on, webhook_token) VALUES (?, ?, ?, ?, ?, ?, ?)", ('mk-1656', 1, 1, 0, 0, 1, ''))
                conn.execute("INSERT OR REPLACE INTO chatops_targets (org_id, provider, name, enabled, last_test_ok, allow_private_egress, webhook_secret_enc) VALUES (?, ?, ?, ?, ?, ?, ?)", (1, 'slack', 'SecOps Alerts', 1, 0, 1, ''))
                conn.execute("INSERT OR REPLACE INTO fin_requests (org_id, number, title, export_flag, supply_chain_status) VALUES (?, ?, ?, ?, ?)", (1, 'REQ-1658', 'Core Firewall Hardware', 1, 'flagged'))
                conn.execute("INSERT OR REPLACE INTO fin_request_lines (request_id, part_no, description, networked, country_of_origin, manufacturer, support_end) VALUES (?, ?, ?, ?, ?, ?, ?)", (1659, 'SW-1659', 'Edge Switch', 1, '', '', ''))
                conn.execute("INSERT OR REPLACE INTO iface_stats (asset_id, name, err_d, disc_d, in_util, out_util) VALUES (?, ?, ?, ?, ?, ?)", (1660, 'eth0-uplink', 14, 9, 91.5, 88.2))
                conn.execute("INSERT OR REPLACE INTO jp_connections (scope_key, kind, org_id, enabled, last_test_ok, project_key) VALUES (?, ?, ?, ?, ?, ?)", ('jp-1661', 'jira', 1, 1, 0, ''))
                conn.execute("INSERT OR REPLACE INTO oscal_ar_diffs (org_id, title, baseline_label, current_label, baseline_sha256, current_sha256, newly_failing_count, created_by, created_ts) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (1, 'Q4 FedRAMP AR Diff', '2026-Q3', '2026-Q4', 'aaa111', 'bbb222', 4, 'svc-ops', '2026-12-26'))
                conn.execute("INSERT OR REPLACE INTO fortigate_patch_exec (plan_id, org_id, target_version, status, tls_verify, error) VALUES (?, ?, ?, ?, ?, ?)", (1663, 1, '7.4.6', 'failed', 0, 'tls handshake error'))
                conn.execute("INSERT OR REPLACE INTO net_intel_domain_posture_cache (domain, dnssec_valid, bod_18_01_compliant, dmarc_record, spf_record, mta_sts_record, checked_at) VALUES (?, ?, ?, ?, ?, ?, ?)", ('example-1664.invalid', 0, 0, '', '', '', '2026-12-26'))
                conn.execute("INSERT OR REPLACE INTO net_intel_http_headers_cache (host, owasp_baseline_pass, csp_present, permissions_policy_present, x_frame_options, hsts, checked_at) VALUES (?, ?, ?, ?, ?, ?, ?)", ('app-1665.invalid', 0, 0, 0, '', '', '2026-12-26'))
                conn.execute("INSERT OR REPLACE INTO cfg_copies (version_id, asset_id, dest_id, dest_rev, object_key, status, verified_sha, last_error) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (1666, 1666, 1, 1, 'backup/cfg-1666.conf', 'failed', '', 'checksum mismatch'))
                conn.execute("INSERT OR REPLACE INTO log_rules (name, pattern, alert_sev, window_min, enabled) VALUES (?, ?, ?, ?, ?)", ('Auth Brute Force', '', '', 0, 1))
                conn.execute("INSERT OR REPLACE INTO mk_devices (conn_id, serial, name, status, eox_status, firmware) VALUES (?, ?, ?, ?, ?, ?)", (1, 'Q2XX-1668-AAAA', 'Branch-MX', 'offline', 'eol', ''))
                conn.execute("INSERT OR REPLACE INTO netbox_connections (scope_key, org_id, enabled, verify_tls, last_test_ok) VALUES (?, ?, ?, ?, ?)", ('nbx-1669', 1, 1, 0, 0))
                conn.execute("INSERT OR REPLACE INTO ocr_results (src_kind, src_id, state, pii) VALUES (?, ?, ?, ?)", ('evidence', 1670, 'failed', 'ssn_detected'))
                conn.execute("INSERT OR REPLACE INTO training_completions (org_id, course_id, learner_name, completed_at, expires_at, score_pct, certificate_ref, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (1, 1, 'svc-ops', '2026-12-01', '2027-12-01', 65, '', '2026-12-01'))
                conn.execute("INSERT OR REPLACE INTO crosswalk_attestations (org_id, kind, pack_key, req_id, status, evidence_sha256, attested_by, attested_ts) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (1, 'control', 'nist-800-53', 'AC-2', 'attested', '', '', ''))
                conn.execute("INSERT OR REPLACE INTO crypto_rotations (kind, status, failed) VALUES (?, ?, ?)", ('vault_kek', 'failed', 3))
                conn.execute("INSERT OR REPLACE INTO dfars_incidents (org_id, title, cui_involved, dibnet_report_no, malware_na, malware_submitted_ts, image_preserved_until) VALUES (?, ?, ?, ?, ?, ?, ?)", (1, 'CUI Endpoint Compromise', 1, '', 0, '', ''))
                conn.commit()
            finally:
                conn.close()

            rollup = grc.audit_enterprise_server_posture()
            assert rollup["summary"]["pillars_total"] == 1675
            assert len(rollup["pillars"]) == 1675
            assert rollup["summary"]["pillars_total"] + 100 == 1775
            present = {p["key"] for p in rollup["pillars"]}
            for k in NEW_KEYS:
                assert k in present, f"Missing pillar {k} in rollup"
                res = getattr(grc, f"audit_{k}")()
                assert len(res["findings"]) >= 1, f"Expected >=1 finding for {k}, got {res}"

            from app.p4 import tenancy as _ten
            orig_auth = _ten.api_auth
            _ten.api_auth = lambda req, scope=None: {"user": "test-admin", "org_id": 1}
            try:
                r_json = client.get("/api/v1/compliance/server-ops-1675p-1775-combined-ipsec-pia-oscal-netintel-dfars-rollup-audit")
                assert r_json.status_code == 200
                body = r_json.json()
                assert body["pillar"] == "server_ops_1675p_1775_combined_ipsec_pia_oscal_netintel_dfars_rollup"
                assert len(body["findings"]) >= 5

                r_md = client.get("/api/v1/compliance/server-ops-1675p-1775-combined-ipsec-pia-oscal-netintel-dfars-rollup-audit?format=md")
                assert r_md.status_code == 200
                assert "1,675-Server / 1,775-Combined" in r_md.text
            finally:
                _ten.api_auth = orig_auth
    finally:
        shutil.rmtree(td, ignore_errors=True)
