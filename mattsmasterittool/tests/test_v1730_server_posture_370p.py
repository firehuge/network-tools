"""v17.3.0-beta.1: 370-Pillar Enterprise Server Posture Milestone (Pillars 361-370)."""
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
    db_file = tmp_path / "test_370p.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})
    db.init()
    yield TestClient(app), db


ROUTES_361_370 = [
    "/api/v1/compliance/server-cisco-connection-tls-verify-and-health-audit",
    "/api/v1/compliance/server-cloud-inv-posture-run-critical-and-evidence-audit",
    "/api/v1/compliance/server-cloud-posture-finding-critical-and-mapping-audit",
    "/api/v1/compliance/server-cloud-posture-run-failure-and-error-audit",
    "/api/v1/compliance/server-cloud-posture-target-cred-and-scope-audit",
    "/api/v1/compliance/server-cmdb-sync-result-failure-and-latency-audit",
    "/api/v1/compliance/server-cmmc-affirmation-expiry-and-esign-audit",
    "/api/v1/compliance/server-cmmc-assessment-ssp-and-closeout-audit",
    "/api/v1/compliance/server-cmp-capa-overdue-and-verification-audit",
    "/api/v1/compliance/server-cmp-dr-test-failure-and-witness-audit",
]


def test_enterprise_server_posture_370_pillars_and_endpoints(client):
    c, _ = client
    from app.p4.grc import audit_enterprise_server_posture
    report = audit_enterprise_server_posture()
    assert report["summary"]["pillars_total"] == 370
    for route in ROUTES_361_370:
        r = c.get(route)
        assert r.status_code == 200, f"{route} failed: {r.status_code} {r.text}"
        body = r.json()
        assert "pillar" in body and "score" in body and "findings" in body
        rmd = c.get(route + "?format=md")
        assert rmd.status_code == 200 and "# " in rmd.text


def test_pillar_361_cisco_connections(client):
    _, db = client
    db.ex("INSERT INTO cisco_connections(kind, scope_key, org_id, enabled, verify_tls, last_test_ok, secret_enc) VALUES ('dnac', 'prod-1', 1, 1, 0, 0, '')")
    from app.p4.grc import audit_server_cisco_connection_tls_verify_and_health_audit
    codes = {f["code"] for f in audit_server_cisco_connection_tls_verify_and_health_audit()["findings"]}
    assert "CISCO_CONN_TLS_VERIFY_DISABLED" in codes
    assert "CISCO_CONN_LAST_TEST_FAILED" in codes
    assert "CISCO_CONN_MISSING_SECRET" in codes


def test_pillar_362_cloud_inv_posture_runs(client):
    _, db = client
    db.ex("INSERT INTO cloud_inv_posture_runs(org_id, triggered_by, critical_failed, high_failed, evidence_sha256, evaluated_at) VALUES (1, 'svc-ops', 2, 6, '', '2026-01-01T00:00:00Z')")
    from app.p4.grc import audit_server_cloud_inv_posture_run_critical_and_evidence_audit
    codes = {f["code"] for f in audit_server_cloud_inv_posture_run_critical_and_evidence_audit()["findings"]}
    assert "CLOUD_INV_RUN_CRITICAL_FAILURES" in codes
    assert "CLOUD_INV_RUN_HIGH_FAILURES" in codes
    assert "CLOUD_INV_RUN_MISSING_EVIDENCE_SHA" in codes


def test_pillar_363_cloud_posture_findings(client):
    _, db = client
    db.ex("INSERT INTO cloud_posture_findings(run_id, target_id, org_id, provider, service, check_id, title, resource_id, status, severity, remediation, nist_controls) VALUES (1, 1, 1, 'aws', 's3', 'S3-01', 'Public Bucket', 'arn:aws:s3:::bkt-1', 'fail', 'critical', '', '')")
    from app.p4.grc import audit_server_cloud_posture_finding_critical_and_mapping_audit
    codes = {f["code"] for f in audit_server_cloud_posture_finding_critical_and_mapping_audit()["findings"]}
    assert "CLOUD_POSTURE_CRITICAL_OPEN" in codes
    assert "CLOUD_POSTURE_MISSING_REMEDIATION" in codes
    assert "CLOUD_POSTURE_UNMAPPED_NIST" in codes


def test_pillar_364_cloud_posture_runs(client):
    _, db = client
    db.ex("INSERT INTO cloud_posture_runs(target_id, org_id, provider, status, critical_failed, error) VALUES (1, 1, 'azure', 'failed', 3, 'auth timeout')")
    from app.p4.grc import audit_server_cloud_posture_run_failure_and_error_audit
    codes = {f["code"] for f in audit_server_cloud_posture_run_failure_and_error_audit()["findings"]}
    assert "CLOUD_POSTURE_RUN_ERROR" in codes
    assert "CLOUD_POSTURE_RUN_CRITICAL_FAILED" in codes


def test_pillar_365_cloud_posture_targets(client):
    _, db = client
    db.ex("INSERT INTO cloud_posture_targets(org_id, provider, label, scope_id, vault_cred_id, cloud_account_id, enabled) VALUES (1, 'gcp', 'prod-gcp', '', NULL, NULL, 1)")
    from app.p4.grc import audit_server_cloud_posture_target_cred_and_scope_audit
    codes = {f["code"] for f in audit_server_cloud_posture_target_cred_and_scope_audit()["findings"]}
    assert "CLOUD_TARGET_MISSING_CRED_OR_ACCOUNT" in codes
    assert "CLOUD_TARGET_MISSING_SCOPE" in codes


def test_pillar_366_cmdb_sync_results(client):
    _, db = client
    db.ex("INSERT INTO cmdb_sync_results(run_id, asset_id, asset_name, source, status, duration_ms, message) VALUES (1, 1, 'app-01', 'servicenow', 'failed', 75000, 'timeout')")
    from app.p4.grc import audit_server_cmdb_sync_result_failure_and_latency_audit
    codes = {f["code"] for f in audit_server_cmdb_sync_result_failure_and_latency_audit()["findings"]}
    assert "CMDB_SYNC_RESULT_FAILED" in codes
    assert "CMDB_SYNC_SLOW_DURATION" in codes


def test_pillar_367_cmmc_affirmations(client):
    _, db = client
    db.ex("INSERT INTO cmmc_affirmations(assessment_id, affirming_official, next_due, sprs_entry_ref, esign_id) VALUES (1, 'svc-ops', '2020-01-01', '', NULL)")
    from app.p4.grc import audit_server_cmmc_affirmation_expiry_and_esign_audit
    codes = {f["code"] for f in audit_server_cmmc_affirmation_expiry_and_esign_audit()["findings"]}
    assert "CMMC_AFFIRMATION_OVERDUE" in codes
    assert "CMMC_AFFIRMATION_MISSING_ESIGN" in codes
    assert "CMMC_AFFIRMATION_MISSING_SPRS_REF" in codes


def test_pillar_368_cmmc_assessments(client):
    _, db = client
    db.ex("INSERT INTO cmmc_assessments(system_id, org_id, name, level, has_ssp, status, closeout_due) VALUES (1, 1, 'Enclave-A', 'L2', 0, 'In progress', '2020-01-01')")
    from app.p4.grc import audit_server_cmmc_assessment_ssp_and_closeout_audit
    codes = {f["code"] for f in audit_server_cmmc_assessment_ssp_and_closeout_audit()["findings"]}
    assert "CMMC_ASSESSMENT_MISSING_SSP" in codes
    assert "CMMC_ASSESSMENT_CLOSEOUT_OVERDUE" in codes


def test_pillar_369_cmp_capa(client):
    _, db = client
    db.ex("INSERT INTO cmp_capa(org_id, capa_key, title, root_cause, due_date, status, verified_ts) VALUES (1, 'CAPA-1', 'Patch Gap', '', '2020-01-01', 'Open', '')")
    db.ex("INSERT INTO cmp_capa(org_id, capa_key, title, root_cause, due_date, status, verified_ts) VALUES (1, 'CAPA-2', 'Log Gap', 'misconfig', '2026-12-31', 'Closed', '')")
    from app.p4.grc import audit_server_cmp_capa_overdue_and_verification_audit
    codes = {f["code"] for f in audit_server_cmp_capa_overdue_and_verification_audit()["findings"]}
    assert "CMP_CAPA_OVERDUE" in codes
    assert "CMP_CAPA_UNVERIFIED_CLOSURE" in codes
    assert "CMP_CAPA_MISSING_ROOT_CAUSE" in codes


def test_pillar_370_cmp_dr_tests(client):
    _, db = client
    db.ex("INSERT INTO cmp_dr_tests(plan_id, test_date, test_type, result, capa_id, poam_id, witness) VALUES (1, '2026-01-01', 'failover', 'failed', NULL, NULL, '')")
    from app.p4.grc import audit_server_cmp_dr_test_failure_and_witness_audit
    codes = {f["code"] for f in audit_server_cmp_dr_test_failure_and_witness_audit()["findings"]}
    assert "CMP_DR_TEST_FAILED" in codes
    assert "CMP_DR_TEST_FAIL_NO_REMEDIATION" in codes
    assert "CMP_DR_TEST_NO_WITNESS" in codes
