"""Tests for 1,025-Pillar Server / 1,125-Combined Drift, DR & CMDB Wave (Pillars 1001-1025)."""
import importlib
import os
import sqlite3
import tempfile
from fastapi.testclient import TestClient


def _boot():
    td = tempfile.TemporaryDirectory()
    db_path = os.path.join(td.name, "test_1025p.db")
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
    "server-ops-cfg-drift-unapproved-audit",
    "server-ops-cfg-drift-unresolved-open-audit",
    "server-ops-baseline-unpinned-sha256-audit",
    "server-ops-baseline-unapproved-or-unattested-audit",
    "server-ops-baseline-no-owner-audit",
    "server-ops-dr-target-no-recovery-site-audit",
    "server-ops-dr-target-tier1-rto-over-4h-audit",
    "server-ops-dr-target-stale-test-cadence-audit",
    "server-ops-device-cred-tls-unverified-audit",
    "server-ops-device-cred-legacy-sha1-kex-audit",
    "server-ops-device-cred-last-test-failed-audit",
    "server-ops-device-cred-orphan-asset-audit",
    "server-ops-app-missing-owner-group-audit",
    "server-ops-app-no-mapped-assets-audit",
    "server-ops-service-missing-sla-or-owner-audit",
    "server-ops-service-tier1-no-user-owner-audit",
    "server-ops-catalog-sensitive-no-change-audit",
    "server-ops-catalog-enabled-no-group-audit",
    "server-ops-backup-restore-sched-disabled-audit",
    "server-ops-backup-restore-last-failed-audit",
    "server-ops-asset-controller-unlinked-audit",
    "server-ops-user-no-email-active-audit",
    "server-ops-cert-self-signed-prod-audit",
    "server-ops-finding-fixed-no-change-or-ticket-audit",
    "server-ops-1025p-1125-combined-drift-dr-rollup-audit",
]


def test_v2320_1025p_cmdb_itsm_endpoints_and_detection():
    td, db_path, client = _boot()
    try:
        with client:
            from app.p4 import grc

            rollup = grc.audit_enterprise_server_posture()
            assert rollup["summary"]["pillars_total"] == 1425
            assert len(rollup["pillars"]) == 1425

            con = sqlite3.connect(db_path)
            con.execute(
                "INSERT INTO cfg_drift (asset_id, ts, status, expected, note) "
                "VALUES (1, '2026-12-25T00:00:00Z', 'open', 0, 'unapproved sshd edit')"
            )
            con.execute(
                "INSERT INTO config_baselines (org_id, name, target_type, status, pinned_sha256, owner_name, review_cadence_days, created_at, updated_at) "
                "VALUES (1, 'rhel9-golden', 'linux', 'active', '', '', 0, '2026-12-25T00:00:00Z', '2026-12-25T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO dr_service_targets (org_id, service_name, tier, target_rto_minutes, target_rpo_minutes, test_cadence_days, recovery_site, owner_name, status, created_at, updated_at) "
                "VALUES (1, 'erp-core', 'tier1', 480, 360, 730, '', '', 'active', '2026-12-25T00:00:00Z', '2026-12-25T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO device_creds (method, vendor, host, port, verify_tls, enabled, last_test, last_ok, legacy_sha1_kex) "
                "VALUES ('ssh', 'linux', '192.0.2.99', 22, 0, 1, '2026-12-25T00:00:00Z', 0, 1)"
            )
            con.execute(
                "INSERT INTO applications (name, owner_group, asset_ids) "
                "VALUES ('billing-portal', '', '[]')"
            )
            con.execute(
                "INSERT INTO catalog (name, group_name, needs_change, enabled, security_sensitive) "
                "VALUES ('root-ssh-grant', '', 0, 1, 1)"
            )
            con.commit()
            con.close()

            assert len(grc.audit_server_ops_cfg_drift_unapproved()["findings"]) >= 1
            assert len(grc.audit_server_ops_cfg_drift_unresolved_open()["findings"]) >= 1
            assert len(grc.audit_server_ops_baseline_unpinned_sha256()["findings"]) >= 1
            assert len(grc.audit_server_ops_baseline_unapproved_or_unattested()["findings"]) >= 1
            assert len(grc.audit_server_ops_baseline_no_owner()["findings"]) >= 1
            assert len(grc.audit_server_ops_dr_target_no_recovery_site()["findings"]) >= 1
            assert len(grc.audit_server_ops_dr_target_tier1_rto_over_4h()["findings"]) >= 1
            assert len(grc.audit_server_ops_dr_target_stale_test_cadence()["findings"]) >= 1
            assert len(grc.audit_server_ops_device_cred_tls_unverified()["findings"]) >= 1
            assert len(grc.audit_server_ops_device_cred_legacy_sha1_kex()["findings"]) >= 1
            assert len(grc.audit_server_ops_device_cred_last_test_failed()["findings"]) >= 1
            assert len(grc.audit_server_ops_app_missing_owner_group()["findings"]) >= 1
            assert len(grc.audit_server_ops_app_no_mapped_assets()["findings"]) >= 1
            assert len(grc.audit_server_ops_catalog_sensitive_no_change()["findings"]) >= 1
            assert len(grc.audit_server_ops_1025p_1125_combined_drift_dr_rollup()["findings"]) >= 1

            routes = {getattr(r, "path", "") for r in grc.router.routes}
            for slug in NEW_SLUGS:
                assert f"/api/v1/compliance/{slug}" in routes
    finally:
        td.cleanup()
