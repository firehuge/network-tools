"""Tests for 1,375-Pillar Server / 1,475-Combined AI-Eval, Restore-Parity, Multi-Cloud CSPM & DFARS-72h IR Wave (Pillars 1351-1375)."""
import importlib
import os
import sqlite3
import tempfile
from fastapi.testclient import TestClient


def _boot():
    td = tempfile.TemporaryDirectory()
    db_path = os.path.join(td.name, "test_1375p.db")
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
    "server-ops-ai-golden-run-failed-or-citation-fail-audit",
    "server-ops-ai-run-unredacted-or-failed-audit",
    "server-ops-backup-restore-schedule-disabled-or-no-alert-audit",
    "server-ops-backup-restore-test-integrity-or-parity-fail-audit",
    "server-ops-backup-restore-test-audit-chain-fail-or-nosha-audit",
    "server-ops-backup-source-no-tls-verify-or-error-audit",
    "server-ops-cloud-inv-connector-failed-or-no-secret-audit",
    "server-ops-cloud-inv-posture-finding-open-crit-high-audit",
    "server-ops-cloud-inv-posture-run-crit-failed-or-nosha-audit",
    "server-ops-cloud-inv-resource-untagged-running-audit",
    "server-ops-cloud-posture-finding-open-crit-high-audit",
    "server-ops-cloud-posture-run-failed-or-crit-gaps-audit",
    "server-ops-cloud-posture-target-no-vault-cred-audit",
    "server-ops-cloud-resource-unattached-or-no-owner-audit",
    "server-ops-cloud-resource-idle-high-spend-audit",
    "server-ops-flow-exporter-orphan-asset-or-zero-pkts-audit",
    "server-ops-flow-conv-cleartext-high-volume-audit",
    "server-ops-flow-ctr-link-saturation-audit",
    "server-ops-ir-exercise-dfars72h-no-deadline-or-aar-audit",
    "server-ops-ir-exercise-open-no-facilitator-audit",
    "server-ops-ir-runbook-no-owner-or-empty-steps-audit",
    "server-ops-ir-runbook-critical-no-dfars-flag-audit",
    "server-ops-vuln-due-hist-pushed-out-audit",
    "server-ops-cloud-cost-unattributed-team-or-project-audit",
    "server-ops-1375p-1475-combined-ai-cloud-ir-rollup-audit",
]


def test_v2460_1375p_ai_cloud_ir_endpoints_and_detection():
    td, db_path, client = _boot()
    try:
        with client:
            from app.p4 import grc

            rollup = grc.audit_enterprise_server_posture()
            assert rollup["summary"]["pillars_total"] == 1600
            assert len(rollup["pillars"]) == 1600

            con = sqlite3.connect(db_path)
            con.execute(
                "INSERT INTO ai_golden_runs (family, ts, model, model_digest, template_version, cases, agree, citation_fail, pass, who, detail) "
                "VALUES ('nist', '2026-12-25T00:00:00Z', 'local-llm', '', 'v1', 10, 8, 2, 0, 'svc-ops', 'fail')"
            )
            con.execute(
                "INSERT INTO backup_restore_tests (org_id, backup_name, backup_sha256, backup_format, status, integrity_ok, table_count, parity_status, audit_chain_status, audit_rows_checked, duration_ms, scratch_cleaned, evidence_sha256, actor, created_at) "
                "VALUES (1, 'nightly.db.gz', 'abc', 'sqlite', 'failed', 0, 100, 'mismatch', 'broken', 10, 500, 0, '', 'svc-ops', '2026-12-25T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO cloud_inv_posture_findings (org_id, run_id, provider, account_or_project, region, resource_id, resource_type, rule_id, domain, severity, status, summary, evaluated_at) "
                "VALUES (1, 1, 'aws', '111122223333', 'us-east-1', 's3-pub-1', 's3', 'CIS-2.1.5', 'storage', 'critical', 'failed', 'Public bucket', '2026-12-25T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO ir_exercises (org_id, runbook_id, runbook_title, run_type, title, dfars_72h_applicable, started_at, dfars_deadline_at, status, facilitator, participants, created_by, updated_at) "
                "VALUES (1, 1, 'Ransomware', 'tabletop', 'Q4 IR Drill', 1, '2026-12-25T00:00:00Z', '', 'open', '', '', 'svc-ops', '2026-12-25T00:00:00Z')"
            )
            con.commit()
            con.close()

            assert len(grc.audit_server_ops_ai_golden_run_failed_or_citation_fail()["findings"]) >= 1
            assert len(grc.audit_server_ops_backup_restore_test_integrity_or_parity_fail()["findings"]) >= 1
            assert len(grc.audit_server_ops_backup_restore_test_audit_chain_fail_or_nosha()["findings"]) >= 1
            assert len(grc.audit_server_ops_cloud_inv_posture_finding_open_crit_high()["findings"]) >= 1
            assert len(grc.audit_server_ops_ir_exercise_dfars72h_no_deadline_or_aar()["findings"]) >= 1
            assert len(grc.audit_server_ops_ir_exercise_open_no_facilitator()["findings"]) >= 1
            assert len(grc.audit_server_ops_1375p_1475_combined_ai_cloud_ir_rollup()["findings"]) >= 3

            routes = {getattr(r, "path", "") for r in grc.router.routes}
            for slug in NEW_SLUGS:
                assert f"/api/v1/compliance/{slug}" in routes
    finally:
        td.cleanup()
