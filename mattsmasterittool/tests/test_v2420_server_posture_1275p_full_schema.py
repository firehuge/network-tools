"""Tests for 1,275-Pillar Server / 1,375-Combined 100%-Schema & Cross-Table Operational Wave (Pillars 1251-1275)."""
import importlib
import os
import sqlite3
import tempfile
from fastapi.testclient import TestClient


def _boot():
    td = tempfile.TemporaryDirectory()
    db_path = os.path.join(td.name, "test_1275p.db")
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
    "server-ops-kb-article-published-no-approval-audit",
    "server-ops-kb-link-orphan-article-audit",
    "server-ops-kb-review-missing-reviewer-or-note-audit",
    "server-ops-kb-run-incomplete-steps-audit",
    "server-ops-kb-version-empty-body-audit",
    "server-ops-kev-epss-critical-percentile-audit",
    "server-ops-kev-feed-config-disabled-or-http-audit",
    "server-ops-kev-import-run-no-sha256-audit",
    "server-ops-key-personnel-overallocated-or-no-letter-audit",
    "server-ops-asset-public-exposed-no-note-or-critical-audit",
    "server-ops-asset-export-controlled-no-owner-audit",
    "server-ops-asset-snmp-v2c-or-login-fail-audit",
    "server-ops-agent-revoked-or-rotate-pending-audit",
    "server-ops-agent-orphan-asset-ref-audit",
    "server-ops-cert-check-error-or-no-auto-renew-audit",
    "server-ops-backup-job-failing-no-ticket-audit",
    "server-ops-backup-run-failed-orphan-job-audit",
    "server-ops-change-high-risk-no-backout-or-test-plan-audit",
    "server-ops-change-closed-failed-no-pir-audit",
    "server-ops-user-admin-no-mfa-or-optout-audit",
    "server-ops-user-break-glass-or-must-change-pw-audit",
    "server-ops-webhook-http-or-no-secret-audit",
    "server-ops-api-token-wildcard-ip-or-no-exp-audit",
    "server-ops-ticket-major-no-commander-or-sla-audit",
    "server-ops-1275p-1375-combined-full-schema-cross-table-rollup-audit",
]


def test_v2420_1275p_full_schema_endpoints_and_detection():
    td, db_path, client = _boot()
    try:
        with client:
            from app.p4 import grc

            rollup = grc.audit_enterprise_server_posture()
            assert rollup["summary"]["pillars_total"] == 1400
            assert len(rollup["pillars"]) == 1400

            con = sqlite3.connect(db_path)
            con.execute(
                "INSERT INTO kb_articles (title, kind, body, status, org_id, approved_by, reviewed_by, next_review) "
                "VALUES ('Runbook A', 'runbook', 'Step 1', 'published', 1, '', '', '')"
            )
            con.execute(
                "INSERT INTO kev_epss_scores (cve_id, epss, percentile, score_date, fetched_at) "
                "VALUES ('CVE-2026-0001', 0.91, 0.99, '2026-12-25', '2026-12-25T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO assets (name, type, ip, public_exposed, exposure_note, exposure_by, export_controlled, owner_group, assigned_to, org_id) "
                "VALUES ('edge-app-01', 'server', '192.0.2.10', 1, '', '', 1, '', '', 1)"
            )
            con.execute(
                "INSERT INTO backup_jobs (name, target, status, failing_since, ticket_id, org_id) "
                "VALUES ('nightly-db', 'db-01', 'failed', '2026-12-25T00:00:00Z', NULL, 1)"
            )
            con.execute(
                "INSERT INTO webhooks (org_id, url, secret_enc, events, active, created_by, ts) "
                "VALUES (1, 'http://192.0.2.20/hook', '', 'all', 1, 'svc-ops', '2026-12-25T00:00:00Z')"
            )
            con.commit()
            con.close()

            assert len(grc.audit_server_ops_kb_article_published_no_approval()["findings"]) >= 1
            assert len(grc.audit_server_ops_kev_epss_critical_percentile()["findings"]) >= 1
            assert len(grc.audit_server_ops_asset_public_exposed_no_note_or_critical()["findings"]) >= 1
            assert len(grc.audit_server_ops_asset_export_controlled_no_owner()["findings"]) >= 1
            assert len(grc.audit_server_ops_backup_job_failing_no_ticket()["findings"]) >= 1
            assert len(grc.audit_server_ops_webhook_http_or_no_secret()["findings"]) >= 1
            assert len(grc.audit_server_ops_1275p_1375_combined_full_schema_cross_table_rollup()["findings"]) >= 1

            routes = {getattr(r, "path", "") for r in grc.router.routes}
            for slug in NEW_SLUGS:
                assert f"/api/v1/compliance/{slug}" in routes
    finally:
        td.cleanup()
