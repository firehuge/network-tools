"""v17.0.0-beta.1: 360-Pillar Enterprise Server Posture Milestone (Pillars 351-360)."""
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
    db_file = tmp_path / "test_360p.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})
    db.init()
    yield TestClient(app), db


ROUTES_351_360 = [
    "/api/v1/compliance/server-cfg-change-check-unapproved-and-sha-audit",
    "/api/v1/compliance/server-cfg-copy-failed-and-unverified-sha-audit",
    "/api/v1/compliance/server-cfg-destination-tls-verify-and-test-health-audit",
    "/api/v1/compliance/server-cfg-drift-unresolved-and-unexpected-audit",
    "/api/v1/compliance/server-cfg-export-run-errors-and-commit-audit",
    "/api/v1/compliance/server-change-org-policy-customer-approval-audit",
    "/api/v1/compliance/server-chatops-delivery-failure-and-retry-audit",
    "/api/v1/compliance/server-chatops-target-private-egress-and-health-audit",
    "/api/v1/compliance/server-cis-attestation-expiry-and-esign-audit",
    "/api/v1/compliance/server-class-c-capture-overdue-and-artifact-audit",
]


def test_enterprise_server_posture_360_pillars_and_endpoints(client):
    c, _ = client
    from app.p4.grc import audit_enterprise_server_posture
    report = audit_enterprise_server_posture()
    assert report["summary"]["pillars_total"] == 360
    for route in ROUTES_351_360:
        r = c.get(route)
        assert r.status_code == 200, f"{route} failed: {r.status_code} {r.text}"
        body = r.json()
        assert "pillar" in body and "score" in body and "findings" in body
        rmd = c.get(route + "?format=md")
        assert rmd.status_code == 200 and "# " in rmd.text


def test_pillar_351_cfg_change_checks(client):
    _, db = client
    db.ex("INSERT INTO cfg_change_checks(asset_id, version_id, prev_id, org_id, status, change_id, decided_by, version_sha) VALUES (1, 1, 0, 1, 'Unapproved', NULL, '', '')")
    db.ex("INSERT INTO cfg_change_checks(asset_id, version_id, prev_id, org_id, status, change_id, decided_by, version_sha) VALUES (1, 2, 1, 1, 'Authorized', 5, '', 'abc123')")
    from app.p4.grc import audit_server_cfg_change_check_unapproved_and_sha_audit
    codes = {f["code"] for f in audit_server_cfg_change_check_unapproved_and_sha_audit()["findings"]}
    assert "CFG_CHANGE_CHECK_UNAPPROVED_NO_CHANGE" in codes
    assert "CFG_CHANGE_CHECK_MISSING_SHA" in codes
    assert "CFG_CHANGE_CHECK_MISSING_DECIDER" in codes


def test_pillar_352_cfg_copies(client):
    _, db = client
    db.ex("INSERT INTO cfg_copies(version_id, asset_id, org_id, dest_id, dest_rev, object_key, status, attempts, last_error, verified_sha) VALUES (1, 1, 1, 1, 1, 'backups/1.cfg', 'failed', 3, 'timeout', '')")
    db.ex("INSERT INTO cfg_copies(version_id, asset_id, org_id, dest_id, dest_rev, object_key, status, attempts, last_error, verified_sha) VALUES (2, 1, 1, 1, 1, 'backups/2.cfg', 'done', 1, '', 'short')")
    from app.p4.grc import audit_server_cfg_copy_failed_and_unverified_sha_audit
    codes = {f["code"] for f in audit_server_cfg_copy_failed_and_unverified_sha_audit()["findings"]}
    assert "CFG_COPY_FAILED" in codes
    assert "CFG_COPY_UNVERIFIED_SHA" in codes


def test_pillar_353_cfg_destinations(client):
    _, db = client
    db.ex("INSERT INTO cfg_destinations(org_id, label, kind, endpoint, bucket, tls_verify, enabled, last_test_ok) VALUES (1, 's3-arch', 's3', 'https://192.0.2.50:9000', 'mmit-backups', 0, 1, 0)")
    from app.p4.grc import audit_server_cfg_destination_tls_verify_and_test_health_audit
    codes = {f["code"] for f in audit_server_cfg_destination_tls_verify_and_test_health_audit()["findings"]}
    assert "CFG_DEST_TLS_VERIFY_DISABLED" in codes
    assert "CFG_DEST_LAST_TEST_FAILED" in codes


def test_pillar_354_cfg_drift(client):
    _, db = client
    db.ex("INSERT INTO cfg_drift(asset_id, version_id, baseline_id, ts, status, change_id, expected, resolved_ts) VALUES (1, 2, 1, '2026-01-01T00:00:00Z', 'open', NULL, 0, '')")
    from app.p4.grc import audit_server_cfg_drift_unresolved_and_unexpected_audit
    codes = {f["code"] for f in audit_server_cfg_drift_unresolved_and_unexpected_audit()["findings"]}
    assert "CFG_DRIFT_UNRESOLVED" in codes
    assert "CFG_DRIFT_UNEXPECTED_NO_CHANGE" in codes


def test_pillar_355_cfg_export_runs(client):
    _, db = client
    db.ex("INSERT INTO cfg_export_runs(dest_id, dest_label, kind, status, errors, error_summary, commit_id) VALUES (1, 'git-cfg', 'git', 'failed', 2, 'push err', '')")
    db.ex("INSERT INTO cfg_export_runs(dest_id, dest_label, kind, status, errors, error_summary, commit_id) VALUES (1, 'git-cfg', 'git', 'ok', 0, '', '')")
    from app.p4.grc import audit_server_cfg_export_run_errors_and_commit_audit
    codes = {f["code"] for f in audit_server_cfg_export_run_errors_and_commit_audit()["findings"]}
    assert "CFG_EXPORT_RUN_ERRORS" in codes
    assert "CFG_EXPORT_GIT_MISSING_COMMIT" in codes


def test_pillar_356_change_org_policy(client):
    _, db = client
    db.ex("INSERT INTO change_org_policy(org_id, require_customer_approval, customer_approval_risks, updated_by, updated_ts) VALUES (1, 0, '', '', '')")
    db.ex("INSERT INTO change_org_policy(org_id, require_customer_approval, customer_approval_risks, updated_by, updated_ts) VALUES (2, 1, '', 'svc-ops', '2026-01-01T00:00:00Z')")
    from app.p4.grc import audit_server_change_org_policy_customer_approval_audit
    codes = {f["code"] for f in audit_server_change_org_policy_customer_approval_audit()["findings"]}
    assert "CHANGE_ORG_POLICY_NO_CUSTOMER_APPROVAL" in codes
    assert "CHANGE_ORG_POLICY_EMPTY_RISK_TIERS" in codes
    assert "CHANGE_ORG_POLICY_NO_ACTOR" in codes


def test_pillar_357_chatops_deliveries(client):
    _, db = client
    db.ex("INSERT INTO chatops_deliveries(org_id, target_id, provider, direction, event_type, severity, status, http_status, attempts) VALUES (1, 1, 'slack', 'outbound', 'alert', 'critical', 'failed', 503, 4)")
    from app.p4.grc import audit_server_chatops_delivery_failure_and_retry_audit
    codes = {f["code"] for f in audit_server_chatops_delivery_failure_and_retry_audit()["findings"]}
    assert "CHATOPS_DELIVERY_FAILED" in codes
    assert "CHATOPS_DELIVERY_RETRY_EXHAUSTED" in codes


def test_pillar_358_chatops_targets(client):
    _, db = client
    db.ex("INSERT INTO chatops_targets(org_id, provider, name, enabled, allow_private_egress, webhook_secret_enc, last_test_ok) VALUES (1, 'slack', 'ops-room', 1, 1, '', 0)")
    from app.p4.grc import audit_server_chatops_target_private_egress_and_health_audit
    codes = {f["code"] for f in audit_server_chatops_target_private_egress_and_health_audit()["findings"]}
    assert "CHATOPS_TARGET_PRIVATE_EGRESS_ALLOWED" in codes
    assert "CHATOPS_TARGET_MISSING_WEBHOOK_SECRET" in codes
    assert "CHATOPS_TARGET_TEST_FAILED" in codes


def test_pillar_359_cis_attest(client):
    _, db = client
    db.ex("INSERT INTO cis_attest(asset_id, control_pk, ctrl_id, framework_key, status, state, evidence_sha, esign_id, expires) VALUES (1, 1, 'CIS-4.1', 'cis-v8', 'pass', 'approved', '', NULL, '2020-01-01')")
    from app.p4.grc import audit_server_cis_attestation_expiry_and_esign_audit
    codes = {f["code"] for f in audit_server_cis_attestation_expiry_and_esign_audit()["findings"]}
    assert "CIS_ATTEST_EXPIRED" in codes
    assert "CIS_ATTEST_MISSING_ESIGN" in codes
    assert "CIS_ATTEST_MISSING_EVIDENCE_SHA" in codes


def test_pillar_360_class_c_captures(client):
    _, db = client
    db.ex("INSERT INTO class_c_captures(org_id, framework_key, control_id, title, owner, next_due_ts, artifact_ids_json, created_by, created_ts, updated_ts) VALUES (1, 'iso-27001', 'A.5.1', 'Policy Review', '', '2020-01-01T00:00:00Z', '[]', 'admin', '2020-01-01T00:00:00Z', '2020-01-01T00:00:00Z')")
    from app.p4.grc import audit_server_class_c_capture_overdue_and_artifact_audit
    codes = {f["code"] for f in audit_server_class_c_capture_overdue_and_artifact_audit()["findings"]}
    assert "CLASS_C_CAPTURE_OVERDUE" in codes
    assert "CLASS_C_CAPTURE_NO_OWNER" in codes
    assert "CLASS_C_CAPTURE_NO_ARTIFACTS" in codes
