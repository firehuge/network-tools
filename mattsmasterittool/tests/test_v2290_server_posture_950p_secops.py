"""Tests for 950-Pillar Server / 1,050-Combined Live-SecOps Wave (Pillars 926-950)."""
import importlib
import os
import sqlite3
import tempfile
from fastapi.testclient import TestClient


def _boot():
    td = tempfile.TemporaryDirectory()
    db_path = os.path.join(td.name, "test_950p.db")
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
    "server-ops-alert-unacked-critical-audit",
    "server-ops-alert-storm-repeat-10x-audit",
    "server-ops-alert-delivery-failed-audit",
    "server-ops-maint-window-no-reason-audit",
    "server-ops-maint-window-unscoped-audit",
    "server-ops-contract-renewal-overdue-audit",
    "server-ops-contract-no-tbm-class-audit",
    "server-ops-vendor-cui-no-fedramp-audit",
    "server-ops-vendor-csl-sanction-hit-audit",
    "server-ops-vendor-high-risk-overdue-review-audit",
    "server-ops-vendor-unapproved-active-audit",
    "server-ops-org-mfa-not-enforced-audit",
    "server-ops-org-cui-ai-enabled-guard-audit",
    "server-ops-circuit-renewal-or-down-audit",
    "server-ops-circuit-no-contract-link-audit",
    "server-ops-patch-job-failed-no-change-audit",
    "server-ops-patch-job-unapproved-reboot-audit",
    "server-ops-patch-job-stuck-pending-audit",
    "server-ops-asset-virtual-no-parent-audit",
    "server-ops-asset-edge-public-no-owner-audit",
    "server-ops-asset-iface-down-critical-audit",
    "server-ops-cert-expiring-30d-no-hook-audit",
    "server-ops-finding-isso-pending-high-audit",
    "server-ops-finding-high-pain-unassigned-audit",
    "server-ops-950p-1050-combined-secops-rollup-audit",
]


def test_v2290_950p_secops_endpoints_and_detection():
    td, db_path, client = _boot()
    try:
        with client:
            from app.p4 import grc

            rollup = grc.audit_enterprise_server_posture()
            assert rollup["summary"]["pillars_total"] == 1450
            assert len(rollup["pillars"]) == 1450

            con = sqlite3.connect(db_path)
            con.execute(
                "INSERT INTO alerts (ts, kind, severity, message, delivered, repeat_count) "
                "VALUES ('2026-12-25T00:00:00Z', 'cpu_spike', 'critical', 'High CPU on 192.0.2.50', 0, 15)"
            )
            con.execute(
                "INSERT INTO vendors (name, holds_cui, fedramp_status, csl_hit, risk_tier, next_review, approved) "
                "VALUES ('example-vendor-ops', 1, 'none', 1, 'critical', '2022-01-01', 0)"
            )
            con.execute(
                "INSERT INTO orgs (name, data_class, require_mfa, ai_enabled) "
                "VALUES ('org-cui-test', 'cui', 0, 1)"
            )
            con.execute(
                "INSERT INTO patch_jobs (kind, status, reboot_policy, exit_code) "
                "VALUES ('security', 'failed', 'force', 1)"
            )
            con.commit()
            con.close()

            assert len(grc.audit_server_ops_alert_unacked_critical()["findings"]) >= 1
            assert len(grc.audit_server_ops_alert_storm_repeat_10x()["findings"]) >= 1
            assert len(grc.audit_server_ops_alert_delivery_failed()["findings"]) >= 1
            assert len(grc.audit_server_ops_vendor_cui_no_fedramp()["findings"]) >= 1
            assert len(grc.audit_server_ops_vendor_csl_sanction_hit()["findings"]) >= 1
            assert len(grc.audit_server_ops_vendor_high_risk_overdue_review()["findings"]) >= 1
            assert len(grc.audit_server_ops_vendor_unapproved_active()["findings"]) >= 1
            assert len(grc.audit_server_ops_org_mfa_not_enforced()["findings"]) >= 1
            assert len(grc.audit_server_ops_org_cui_ai_enabled_guard()["findings"]) >= 1
            assert len(grc.audit_server_ops_patch_job_failed_no_change()["findings"]) >= 1
            assert len(grc.audit_server_ops_patch_job_unapproved_reboot()["findings"]) >= 1
            assert len(grc.audit_server_ops_950p_1050_combined_secops_rollup()["findings"]) >= 1

            routes = {getattr(r, "path", "") for r in grc.router.routes}
            for slug in NEW_SLUGS:
                assert f"/api/v1/compliance/{slug}" in routes
    finally:
        td.cleanup()
