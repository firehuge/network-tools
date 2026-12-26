"""Tests for HISTORIC 1,300-Pillar Server / 1,400-Combined Landmark Wave (Pillars 1276-1300)."""
import importlib
import os
import sqlite3
import tempfile
from fastapi.testclient import TestClient


def _boot():
    td = tempfile.TemporaryDirectory()
    db_path = os.path.join(td.name, "test_1300p.db")
    os.environ["ITOPS_DB"] = db_path
    os.environ["DATA_DIR"] = td.name
    os.environ["ITOPS_POLLER"] = "0"
    os.environ["ITOPS_SCANNER"] = "0"
    os.environ["ITOPS_RUNNER"] = "0"
    os.environ["ITOPS_P4"] = "1"
    import app.db as db_mod
    import app.main as main_mod
    importlib.reload(db_mod)
    importlib.reload(main_mod)
    client = TestClient(main_mod.app)
    return td, db_path, client


NEW_SLUGS = [
    "server-ops-alert-critical-unacked-or-no-ticket-audit",
    "server-ops-alert-flapping-high-repeat-count-audit",
    "server-ops-problem-critical-no-root-cause-or-owner-audit",
    "server-ops-problem-resolved-no-kb-or-fix-change-audit",
    "server-ops-circuit-active-no-contract-or-support-audit",
    "server-ops-circuit-orphan-asset-or-sites-audit",
    "server-ops-contract-missing-owner-or-renewal-audit",
    "server-ops-contract-zero-cost-or-missing-fin-class-audit",
    "server-ops-patch-job-failed-or-nonzero-exit-audit",
    "server-ops-patch-job-reboot-no-change-id-audit",
    "server-ops-maint-window-no-reason-or-inverted-time-audit",
    "server-ops-vendor-cui-no-fedramp-or-equiv-audit",
    "server-ops-vendor-csl-sanctions-hit-audit",
    "server-ops-vendor-missing-24x7-or-escalation-audit",
    "server-ops-subnet-missing-vlan-or-gateway-audit",
    "server-ops-subnet-missing-vrf-or-cidr-audit",
    "server-ops-cloud-account-error-or-no-owner-audit",
    "server-ops-cloud-account-no-creds-or-never-synced-audit",
    "server-ops-asset-eol-or-warranty-expired-audit",
    "server-ops-asset-high-resource-saturation-audit",
    "server-ops-asset-interface-down-on-critical-audit",
    "server-ops-cert-weak-key-or-sha1-sig-audit",
    "server-ops-user-failed-logins-or-expired-active-audit",
    "server-ops-ticket-sla-unresponded-critical-audit",
    "server-ops-1300p-1400-combined-landmark-rollup-audit",
]


def test_v2430_1300p_landmark_endpoints_and_detection():
    td, db_path, client = _boot()
    try:
        with client:
            from app.p4 import grc

            rollup = grc.audit_enterprise_server_posture()
            assert rollup["summary"]["pillars_total"] == 1575
            assert len(rollup["pillars"]) == 1575

            con = sqlite3.connect(db_path)
            con.execute(
                "INSERT INTO alerts (ts, kind, severity, message, delivered, org_id, resolved_ts, acked_by, repeat_count) "
                "VALUES ('2026-12-25T00:00:00Z', 'cpu_crit', 'critical', 'CPU 99%', 0, 1, '', '', 15)"
            )
            con.execute(
                "INSERT INTO vendors (name, org_id, approved, risk_tier, holds_cui, fedramp_status, csl_hit) "
                "VALUES ('Risky Supplier LLC', 1, 0, 'critical', 1, '', 1)"
            )
            con.execute(
                "INSERT INTO certs (name, host, port, key_type, key_size, sig_alg, status, org_id) "
                "VALUES ('legacy-tls', 'app.example.net', 443, 'rsa', 1024, 'sha1WithRSAEncryption', 'active', 1)"
            )
            con.execute(
                "INSERT INTO patch_jobs (asset_id, kind, status, reboot_policy, change_id, exit_code) "
                "VALUES (1, 'security', 'failed', 'auto', NULL, 2)"
            )
            con.execute(
                "INSERT INTO assets (name, type, ip, criticality, cpu, iface_down, hw_eol_checked_at, os_eol_checked_at, org_id) "
                "VALUES ('core-db-01', 'server', '198.51.100.10', 'critical', 95, 2, '', '', 1)"
            )
            con.commit()
            con.close()

            assert len(grc.audit_server_ops_alert_critical_unacked_or_no_ticket()["findings"]) >= 1
            assert len(grc.audit_server_ops_alert_flapping_high_repeat_count()["findings"]) >= 1
            assert len(grc.audit_server_ops_vendor_cui_no_fedramp_or_equiv()["findings"]) >= 1
            assert len(grc.audit_server_ops_vendor_csl_sanctions_hit()["findings"]) >= 1
            assert len(grc.audit_server_ops_cert_weak_key_or_sha1_sig()["findings"]) >= 1
            assert len(grc.audit_server_ops_patch_job_failed_or_nonzero_exit()["findings"]) >= 1
            assert len(grc.audit_server_ops_patch_job_reboot_no_change_id()["findings"]) >= 1
            assert len(grc.audit_server_ops_asset_high_resource_saturation()["findings"]) >= 1
            assert len(grc.audit_server_ops_asset_interface_down_on_critical()["findings"]) >= 1
            assert len(grc.audit_server_ops_1300p_1400_combined_landmark_rollup()["findings"]) >= 3

            routes = {getattr(r, "path", "") for r in grc.router.routes}
            for slug in NEW_SLUGS:
                assert f"/api/v1/compliance/{slug}" in routes
    finally:
        td.cleanup()
