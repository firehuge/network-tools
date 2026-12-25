"""Tests for 1,175-Pillar Server / 1,275-Combined SCAP, Patch, DR, POA&M & Perimeter-TLS Wave (Pillars 1151-1175)."""
import importlib
import os
import sqlite3
import tempfile
from fastapi.testclient import TestClient


def _boot():
    td = tempfile.TemporaryDirectory()
    db_path = os.path.join(td.name, "test_1175p.db")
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
    "server-ops-asset-patch-security-backlog-audit",
    "server-ops-asset-patch-reboot-required-audit",
    "server-ops-linux-scan-low-score-audit",
    "server-ops-linux-scan-artifact-no-sha256-audit",
    "server-ops-linux-evid-unsigned-or-no-manifest-audit",
    "server-ops-linux-evid-item-no-sha256-audit",
    "server-ops-audit-bundle-unsigned-audit",
    "server-ops-audit-pbc-missing-evidence-audit",
    "server-ops-audit-anchor-missing-sig-audit",
    "server-ops-backup-restore-test-failed-audit",
    "server-ops-backup-restore-uncleaned-scratch-audit",
    "server-ops-backup-source-tls-disabled-audit",
    "server-ops-dr-exercise-sla-breach-audit",
    "server-ops-cmp-dr-plan-no-owner-or-review-audit",
    "server-ops-cmmc-assess-no-ssp-or-low-score-audit",
    "server-ops-sprs-assess-no-ssp-or-unsubmitted-audit",
    "server-ops-poam-item-open-no-poc-or-due-audit",
    "server-ops-poam-plan-missing-issm-or-isso-audit",
    "server-ops-risk-waiver-no-compensating-ctrl-audit",
    "server-ops-sc-waiver-no-esign-or-expiry-audit",
    "server-ops-inbound-webhook-no-secret-audit",
    "server-ops-perimeter-audit-noncompliant-bod1801-audit",
    "server-ops-tls-audit-noncompliant-800-52-audit",
    "server-ops-network-patch-plan-unapproved-audit",
    "server-ops-1175p-1275-combined-scap-patch-poam-rollup-audit",
]


def test_v2380_1175p_scap_patch_poam_endpoints_and_detection():
    td, db_path, client = _boot()
    try:
        with client:
            from app.p4 import grc

            rollup = grc.audit_enterprise_server_posture()
            assert rollup["summary"]["pillars_total"] == 1300
            assert len(rollup["pillars"]) == 1300

            con = sqlite3.connect(db_path)
            con.execute(
                "INSERT INTO asset_patch_status (asset_id, os_family, os_name, pending_security, reboot_required) "
                "VALUES (101, 'linux', 'Rocky 9', 4, 1)"
            )
            con.execute(
                "INSERT INTO linux_scan_profiles (asset_id, profile_id, profile_title, score, failed) "
                "VALUES (101, 'stig', 'RHEL9 STIG', 68.5, 12)"
            )
            con.execute(
                "INSERT INTO audit_bundle_runs (org_id, bundle_id, filename, bundle_sha256, signed, actor, created_at) "
                "VALUES (1, 'bnd-1', 'bnd.zip', '', 0, 'admin', '2026-12-25T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO backup_restore_tests (org_id, backup_name, status, integrity_ok, scratch_cleaned, evidence_sha256, created_at) "
                "VALUES (1, 'nightly.db', 'failed', 0, 0, '', '2026-12-25T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO net_intel_perimeter_audit_cache (domain, bod_18_01_compliant, nist_800_52_compliant, checked_at) "
                "VALUES ('example.org', 0, 0, '2026-12-25T00:00:00Z')"
            )
            con.commit()
            con.close()

            assert len(grc.audit_server_ops_asset_patch_security_backlog()["findings"]) >= 1
            assert len(grc.audit_server_ops_asset_patch_reboot_required()["findings"]) >= 1
            assert len(grc.audit_server_ops_linux_scan_low_score()["findings"]) >= 1
            assert len(grc.audit_server_ops_audit_bundle_unsigned()["findings"]) >= 1
            assert len(grc.audit_server_ops_backup_restore_test_failed()["findings"]) >= 1
            assert len(grc.audit_server_ops_backup_restore_uncleaned_scratch()["findings"]) >= 1
            assert len(grc.audit_server_ops_perimeter_audit_noncompliant_bod1801()["findings"]) >= 1
            assert len(grc.audit_server_ops_1175p_1275_combined_scap_patch_poam_rollup()["findings"]) >= 1

            routes = {getattr(r, "path", "") for r in grc.router.routes}
            for slug in NEW_SLUGS:
                assert f"/api/v1/compliance/{slug}" in routes
    finally:
        td.cleanup()
