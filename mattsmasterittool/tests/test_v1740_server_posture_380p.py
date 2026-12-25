"""v17.4.0-beta.1: 380-Pillar Enterprise Server Posture Milestone (Pillars 371-380)."""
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
    db_file = tmp_path / "test_380p.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})
    db.init()
    yield TestClient(app), db


ROUTES_371_380 = [
    "/api/v1/compliance/server-cmp-ar-campaign-overdue-and-esign-audit",
    "/api/v1/compliance/server-cmp-ar-item-undecided-and-terminated-audit",
    "/api/v1/compliance/server-cmp-cdrl-overdue-and-acceptance-audit",
    "/api/v1/compliance/server-cmp-dr-plan-review-and-rto-rpo-audit",
    "/api/v1/compliance/server-cmp-poam-overdue-and-high-severity-audit",
    "/api/v1/compliance/server-conmon-dr-pending-and-justification-audit",
    "/api/v1/compliance/server-conmon-sla-policy-threshold-and-autopromote-audit",
    "/api/v1/compliance/server-control-eval-failed-and-expired-audit",
    "/api/v1/compliance/server-crosswalk-attestation-expiry-and-sha-audit",
    "/api/v1/compliance/server-crypto-rotation-failure-and-incomplete-audit",
]


def test_enterprise_server_posture_380_pillars_and_endpoints(client):
    c, _ = client
    from app.p4.grc import audit_enterprise_server_posture
    report = audit_enterprise_server_posture()
    assert report["summary"]["pillars_total"] == 380
    for route in ROUTES_371_380:
        r = c.get(route)
        assert r.status_code == 200, f"{route} failed: {r.status_code} {r.text}"
        body = r.json()
        assert "pillar" in body and "score" in body and "findings" in body
        rmd = c.get(route + "?format=md")
        assert rmd.status_code == 200 and "# " in rmd.text


def test_pillar_371_cmp_ar_campaigns(client):
    _, db = client
    db.ex("INSERT INTO cmp_ar_campaigns(org_id, name, due_date, status, esign_id) VALUES (1, 'Q1-AR', '2020-01-01', 'Open', NULL)")
    db.ex("INSERT INTO cmp_ar_campaigns(org_id, name, due_date, status, esign_id) VALUES (1, 'Q2-AR', '2026-12-31', 'Completed', NULL)")
    from app.p4.grc import audit_server_cmp_ar_campaign_overdue_and_esign_audit
    codes = {f["code"] for f in audit_server_cmp_ar_campaign_overdue_and_esign_audit()["findings"]}
    assert "CMP_AR_CAMPAIGN_OVERDUE" in codes
    assert "CMP_AR_CAMPAIGN_MISSING_ESIGN" in codes


def test_pillar_372_cmp_ar_items(client):
    _, db = client
    db.ex("INSERT INTO cmp_ar_items(campaign_id, username, person_status, decision) VALUES (1, 'user-1', 'terminated', '')")
    from app.p4.grc import audit_server_cmp_ar_item_undecided_and_terminated_audit
    codes = {f["code"] for f in audit_server_cmp_ar_item_undecided_and_terminated_audit()["findings"]}
    assert "CMP_AR_TERMINATED_USER_NOT_REVOKED" in codes
    assert "CMP_AR_ITEM_UNDECIDED" in codes


def test_pillar_373_cmp_cdrl(client):
    _, db = client
    db.ex("INSERT INTO cmp_cdrl(org_id, cdrl_no, title, due_date, owner, status, esign_id) VALUES (1, 'A001', 'Monthly Status', '2020-01-01', '', 'Draft', NULL)")
    db.ex("INSERT INTO cmp_cdrl(org_id, cdrl_no, title, due_date, owner, status, esign_id) VALUES (1, 'A002', 'Final Report', '2026-12-31', 'svc-ops', 'Accepted', NULL)")
    from app.p4.grc import audit_server_cmp_cdrl_overdue_and_acceptance_audit
    codes = {f["code"] for f in audit_server_cmp_cdrl_overdue_and_acceptance_audit()["findings"]}
    assert "CMP_CDRL_OVERDUE" in codes
    assert "CMP_CDRL_ACCEPTED_MISSING_ESIGN" in codes
    assert "CMP_CDRL_MISSING_OWNER" in codes


def test_pillar_374_cmp_dr_plans(client):
    _, db = client
    db.ex("INSERT INTO cmp_dr_plans(org_id, name, rto_min, rpo_min, failover_steps, last_reviewed) VALUES (1, 'Core-DB', NULL, NULL, '', '')")
    from app.p4.grc import audit_server_cmp_dr_plan_review_and_rto_rpo_audit
    codes = {f["code"] for f in audit_server_cmp_dr_plan_review_and_rto_rpo_audit()["findings"]}
    assert "CMP_DR_PLAN_MISSING_RTO_RPO" in codes
    assert "CMP_DR_PLAN_MISSING_FAILOVER_STEPS" in codes
    assert "CMP_DR_PLAN_NEVER_REVIEWED" in codes


def test_pillar_375_cmp_poam(client):
    _, db = client
    db.ex("INSERT INTO cmp_poam(org_id, poam_key, title, severity, owner, scheduled_completion, status) VALUES (1, 'POAM-1', 'TLS Gap', 'High', '', '2020-01-01', 'Open')")
    from app.p4.grc import audit_server_cmp_poam_overdue_and_high_severity_audit
    codes = {f["code"] for f in audit_server_cmp_poam_overdue_and_high_severity_audit()["findings"]}
    assert "CMP_POAM_OVERDUE" in codes
    assert "CMP_POAM_MISSING_OWNER" in codes


def test_pillar_376_conmon_dr(client):
    _, db = client
    db.ex("INSERT INTO conmon_dr(system_id, dr_type, justification, status, decided_by) VALUES (1, 'False Positive', '', 'Pending', '')")
    db.ex("INSERT INTO conmon_dr(system_id, dr_type, justification, status, decided_by) VALUES (1, 'Risk Adjustment', 'Compensating control', 'Approved', '')")
    from app.p4.grc import audit_server_conmon_dr_pending_and_justification_audit
    codes = {f["code"] for f in audit_server_conmon_dr_pending_and_justification_audit()["findings"]}
    assert "CONMON_DR_PENDING_DECISION" in codes
    assert "CONMON_DR_MISSING_JUSTIFICATION" in codes
    assert "CONMON_DR_APPROVED_WITHOUT_DECIDER" in codes


def test_pillar_377_conmon_sla_policies(client):
    _, db = client
    db.ex("INSERT INTO conmon_sla_policies(org_id, critical_days, high_days, medium_days, auto_promote_enabled) VALUES (1, 30, 60, 120, 0)")
    from app.p4.grc import audit_server_conmon_sla_policy_threshold_and_autopromote_audit
    codes = {f["code"] for f in audit_server_conmon_sla_policy_threshold_and_autopromote_audit()["findings"]}
    assert "CONMON_SLA_CRITICAL_EXCEEDS_15D" in codes
    assert "CONMON_SLA_HIGH_EXCEEDS_30D" in codes
    assert "CONMON_SLA_AUTOPROMOTE_DISABLED" in codes


def test_pillar_378_control_eval(client):
    _, db = client
    db.ex("INSERT INTO control_eval(framework_key, ctrl_id, method, result, state, expires) VALUES ('nist', 'AC-2', 'rule', 'fail', 'final', '2020-01-01')")
    db.ex("INSERT INTO control_eval(framework_key, ctrl_id, method, result, state, expires) VALUES ('nist', 'AU-2', 'attest', 'needs_evidence', 'proposed', '2028-01-01')")
    from app.p4.grc import audit_server_control_eval_failed_and_expired_audit
    codes = {f["code"] for f in audit_server_control_eval_failed_and_expired_audit()["findings"]}
    assert "CONTROL_EVAL_FAILED" in codes
    assert "CONTROL_EVAL_NEEDS_EVIDENCE" in codes
    assert "CONTROL_EVAL_EXPIRED" in codes


def test_pillar_379_crosswalk_attestations(client):
    _, db = client
    db.ex("INSERT INTO crosswalk_attestations(org_id, kind, pack_key, req_id, status, evidence_sha256, expires) VALUES (1, 'ctrl', 'iso27001', 'A.5.1', 'pass', '', '2020-01-01')")
    from app.p4.grc import audit_server_crosswalk_attestation_expiry_and_sha_audit
    codes = {f["code"] for f in audit_server_crosswalk_attestation_expiry_and_sha_audit()["findings"]}
    assert "CROSSWALK_ATTESTATION_EXPIRED" in codes
    assert "CROSSWALK_ATTESTATION_MISSING_SHA" in codes


def test_pillar_380_crypto_rotations(client):
    _, db = client
    db.ex("INSERT INTO crypto_rotations(kind, status, scanned, reencrypted, failed, finished) VALUES ('fernet', 'failed', 100, 95, 5, '')")
    from app.p4.grc import audit_server_crypto_rotation_failure_and_incomplete_audit
    codes = {f["code"] for f in audit_server_crypto_rotation_failure_and_incomplete_audit()["findings"]}
    assert "CRYPTO_ROTATION_FAILED" in codes
    assert "CRYPTO_ROTATION_PARTIAL_FAILURES" in codes
    assert "CRYPTO_ROTATION_UNFINISHED" in codes
