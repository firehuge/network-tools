"""v16.8.0-beta.1: 350-Pillar Enterprise Server Posture Milestone (Pillars 341-350)."""
import os
os.environ.setdefault("ITOPS_POLLER", "0")
os.environ.setdefault("ITOPS_SCANNER", "0")
os.environ.setdefault("ITOPS_RUNNER", "0")
os.environ.setdefault("ITOPS_P4", "0")
import pytest
from fastapi.testclient import TestClient
from app.main import app
from app import db
from app.p4 import tenancy


@pytest.fixture()
def client(tmp_path, monkeypatch):
    db_file = tmp_path / "test_350p.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})
    db.init()
    yield TestClient(app), db


ROUTES_341_350 = [
    "/api/v1/compliance/server-agent-sbom-snapshot-freshness-and-coverage-audit",
    "/api/v1/compliance/server-alert-suppression-critical-and-unwindowed-audit",
    "/api/v1/compliance/server-api-client-secret-rotation-and-wildcard-scope-audit",
    "/api/v1/compliance/server-asset-service-stopped-auto-and-alert-drift-audit",
    "/api/v1/compliance/server-backup-job-rpo-breach-and-failure-ticket-audit",
    "/api/v1/compliance/server-backup-source-tls-verify-and-poll-error-audit",
    "/api/v1/compliance/server-capture-task-overdue-and-missing-evidence-audit",
    "/api/v1/compliance/server-catalog-fulfillment-failure-and-change-link-audit",
    "/api/v1/compliance/server-catalog-org-settings-audit-trail-and-disable-audit",
    "/api/v1/compliance/server-certauto-facts-staleness-and-payload-audit",
]


def test_enterprise_server_posture_350_pillars_and_endpoints(client):
    c, _ = client
    from app.p4.grc import audit_enterprise_server_posture
    report = audit_enterprise_server_posture()
    assert report["summary"]["pillars_total"] == 350
    for route in ROUTES_341_350:
        r = c.get(route)
        assert r.status_code == 200, f"{route} failed: {r.status_code} {r.text}"
        body = r.json()
        assert "pillar" in body and "score" in body and "findings" in body
        rmd = c.get(route + "?format=md")
        assert rmd.status_code == 200 and "# " in rmd.text


def test_pillar_341_agent_sbom_snapshots(client):
    _, db = client
    db.ex("INSERT INTO agent_sbom_snapshots(org_id, asset_id, pkg_manager, pkg_count, top_packages_json, collected_ts) VALUES (1, 1, 'apt', 0, '[]', '')")
    from app.p4.grc import audit_server_agent_sbom_snapshot_freshness_and_coverage_audit
    codes = {f["code"] for f in audit_server_agent_sbom_snapshot_freshness_and_coverage_audit()["findings"]}
    assert "AGENT_SBOM_EMPTY_PACKAGES" in codes
    assert "AGENT_SBOM_MISSING_TOP_PACKAGES" in codes
    assert "AGENT_SBOM_MISSING_TIMESTAMP" in codes


def test_pillar_342_alert_suppressions(client):
    _, db = client
    db.ex("INSERT INTO alert_suppressions(ts, org_id, asset_id, kind, severity, message, reason, window_id) VALUES ('2026-01-01T00:00:00Z', 1, 1, 'cpu', 'critical', 'high cpu', '', NULL)")
    from app.p4.grc import audit_server_alert_suppression_critical_and_unwindowed_audit
    codes = {f["code"] for f in audit_server_alert_suppression_critical_and_unwindowed_audit()["findings"]}
    assert "ALERT_SUPPRESSION_UNWINDOWED_HIGH_SEV" in codes
    assert "ALERT_SUPPRESSION_MISSING_REASON" in codes


def test_pillar_343_api_clients(client):
    _, db = client
    db.ex("INSERT INTO api_clients(org_id, name, client_id, secret_hash, scopes, created_by, ts, disabled, prev_secret_hash, prev_until, rotated_ts) VALUES (1, 'ci-bot', 'cli-1', 'h1', '*', 'svc-ops', '2026-01-01T00:00:00Z', 0, 'h0', '', '')")
    from app.p4.grc import audit_server_api_client_secret_rotation_and_wildcard_scope_audit
    codes = {f["code"] for f in audit_server_api_client_secret_rotation_and_wildcard_scope_audit()["findings"]}
    assert "API_CLIENT_WILDCARD_SCOPE" in codes
    assert "API_CLIENT_NEVER_ROTATED" in codes
    assert "API_CLIENT_UNBOUNDED_DUAL_SECRET" in codes


def test_pillar_344_asset_services(client):
    _, db = client
    db.ex("INSERT INTO asset_services(asset_id, name, display, status, start_type, last_seen, alert_id) VALUES (1, 'sshd', 'OpenSSH', 'stopped', 'auto', '2026-01-01T00:00:00Z', 42)")
    from app.p4.grc import audit_server_asset_service_stopped_auto_and_alert_drift_audit
    codes = {f["code"] for f in audit_server_asset_service_stopped_auto_and_alert_drift_audit()["findings"]}
    assert "ASSET_SERVICE_AUTO_STOPPED" in codes
    assert "ASSET_SERVICE_ACTIVE_ALERT" in codes


def test_pillar_345_backup_jobs(client):
    _, db = client
    db.ex("INSERT INTO backup_jobs(source_id, ext_id, name, target, asset_id, status, last_run, last_success, detail, rpo_hours, failing_since, ticket_id, updated, org_id) VALUES (1, 'j1', 'nightly-db', 'srv-01', 1, 'failed', '2026-01-01T00:00:00Z', '', 'timeout', 24, '2026-01-01T00:00:00Z', NULL, '2026-01-01T00:00:00Z', 1)")
    from app.p4.grc import audit_server_backup_job_rpo_breach_and_failure_ticket_audit
    codes = {f["code"] for f in audit_server_backup_job_rpo_breach_and_failure_ticket_audit()["findings"]}
    assert "BACKUP_JOB_FAILED" in codes
    assert "BACKUP_JOB_FAILURE_UNTICKETED" in codes
    assert "BACKUP_JOB_NO_SUCCESS_HISTORY" in codes


def test_pillar_346_backup_sources(client):
    _, db = client
    db.ex("INSERT INTO backup_sources(name, vendor, url, cred_id, verify_tls, enabled, poll_min, last_poll, last_error, created, org_id) VALUES ('veeam-1', 'veeam', 'https://192.0.2.40:9419', NULL, 0, 1, 15, '2026-01-01T00:00:00Z', 'tls error', '2026-01-01T00:00:00Z', 1)")
    from app.p4.grc import audit_server_backup_source_tls_verify_and_poll_error_audit
    codes = {f["code"] for f in audit_server_backup_source_tls_verify_and_poll_error_audit()["findings"]}
    assert "BACKUP_SOURCE_TLS_VERIFY_DISABLED" in codes
    assert "BACKUP_SOURCE_POLL_ERROR" in codes
    assert "BACKUP_SOURCE_MISSING_CRED" in codes


def test_pillar_347_capture_tasks(client):
    _, db = client
    db.ex("INSERT INTO capture_tasks(asset_id, framework_key, ctrl_id, assignee, due, state, artifact_ids, required) VALUES (1, 'nist-800-53', 'AC-2', '', '2020-01-01', 'open', '[]', 1)")
    db.ex("INSERT INTO capture_tasks(asset_id, framework_key, ctrl_id, assignee, due, state, artifact_ids, required) VALUES (1, 'nist-800-53', 'AU-2', 'svc-ops', '2026-12-31', 'completed', '[]', 1)")
    from app.p4.grc import audit_server_capture_task_overdue_and_missing_evidence_audit
    codes = {f["code"] for f in audit_server_capture_task_overdue_and_missing_evidence_audit()["findings"]}
    assert "CAPTURE_TASK_OVERDUE" in codes
    assert "CAPTURE_TASK_COMPLETED_WITHOUT_ARTIFACTS" in codes
    assert "CAPTURE_TASK_UNASSIGNED" in codes


def test_pillar_348_catalog_fulfillments(client):
    _, db = client
    db.ex("INSERT INTO catalog_fulfillments(org_id, catalog_id, item_key, handler_key, status, change_id, idempotency_key, error, actor) VALUES (1, 1, 'dns-rec', 'dns', 'failed', NULL, '', 'boom', 'svc-ops')")
    from app.p4.grc import audit_server_catalog_fulfillment_failure_and_change_link_audit
    codes = {f["code"] for f in audit_server_catalog_fulfillment_failure_and_change_link_audit()["findings"]}
    assert "CATALOG_FULFILLMENT_FAILED" in codes
    assert "CATALOG_FULFILLMENT_NO_CHANGE_ID" in codes
    assert "CATALOG_FULFILLMENT_NO_IDEMPOTENCY_KEY" in codes


def test_pillar_349_catalog_org_settings(client):
    _, db = client
    db.ex("INSERT INTO catalog_org_settings(org_id, catalog_id, enabled, updated_by, updated_ts) VALUES (1, 2, 0, '', '')")
    from app.p4.grc import audit_server_catalog_org_settings_audit_trail_and_disable_audit
    codes = {f["code"] for f in audit_server_catalog_org_settings_audit_trail_and_disable_audit()["findings"]}
    assert "CATALOG_ORG_SETTING_NO_ACTOR" in codes
    assert "CATALOG_ORG_SETTING_NO_TIMESTAMP" in codes


def test_pillar_350_certauto_facts(client):
    _, db = client
    db.ex("INSERT INTO certauto_facts(asset_id, org_id, kind, facts, who, ts) VALUES (1, 1, 'tls', '{}', '', '')")
    from app.p4.grc import audit_server_certauto_facts_staleness_and_payload_audit
    codes = {f["code"] for f in audit_server_certauto_facts_staleness_and_payload_audit()["findings"]}
    assert "CERTAUTO_FACTS_EMPTY_PAYLOAD" in codes
    assert "CERTAUTO_FACTS_MISSING_ACTOR" in codes
    assert "CERTAUTO_FACTS_MISSING_TIMESTAMP" in codes
