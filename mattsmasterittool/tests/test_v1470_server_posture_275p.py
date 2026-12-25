"""Unit tests for v14.7.0 275-Pillar Enterprise Server Posture Milestone (Pillars 271-275)."""
from fastapi.testclient import TestClient


def _boot(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_275p.db"
    monkeypatch.setenv("ITOPS_DB", str(db_file))
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ITOPS_POLLER", "0")
    monkeypatch.setenv("ITOPS_SCANNER", "0")
    monkeypatch.setenv("ITOPS_RUNNER", "0")
    from app import db
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    db.init()
    from app.p4 import MODULES
    for m in MODULES:
        if hasattr(m, "init"):
            try:
                m.init()
            except Exception:
                pass
    from app.main import app
    from app.p4 import tenancy
    monkeypatch.setattr(
        tenancy,
        "api_auth",
        lambda req, scope=None: {"user": "svc-ops", "role": "admin", "scopes": ["*"]},
    )
    return TestClient(app), db


def test_pillar_271_agency_checklist_audit(tmp_path, monkeypatch):
    _, db = _boot(tmp_path, monkeypatch)
    from app.p4.grc import audit_server_agency_checklist_open_findings_and_unreviewed_audit

    clean = audit_server_agency_checklist_open_findings_and_unreviewed_audit()
    assert clean["pillar"] == "server_agency_checklist_open_findings_and_unreviewed_audit"
    assert clean["status"] == "pass"

    db.ex(
        "INSERT INTO agency_checklist_items (checklist_id, org_id, control_id, title, severity, status) "
        "VALUES (1, 1, 'CTRL-271A', 'FIPS Crypto Boundary', 'critical', 'open')"
    )
    db.ex(
        "INSERT INTO agency_checklist_items (checklist_id, org_id, control_id, title, severity, status) "
        "VALUES (1, 1, 'CTRL-271B', 'Privileged MFA', 'high', 'not_reviewed')"
    )
    dirty = audit_server_agency_checklist_open_findings_and_unreviewed_audit()
    assert dirty["summary"]["open_crit_high"] == 1
    assert dirty["summary"]["unreviewed_high"] == 1
    assert dirty["status"] in ("warn", "fail")


def test_pillar_272_api_write_toggle_audit(tmp_path, monkeypatch):
    _, db = _boot(tmp_path, monkeypatch)
    from app.p4.grc import audit_server_api_write_toggle_exposure_and_governance_audit

    clean = audit_server_api_write_toggle_exposure_and_governance_audit()
    assert clean["pillar"] == "server_api_write_toggle_exposure_and_governance_audit"
    assert clean["status"] == "pass"

    db.ex(
        "INSERT OR REPLACE INTO api_write_toggles (org_id, scope, enabled, updated_by, updated_ts) "
        "VALUES (1, '*', 1, '', '2026-12-25T08:00:00Z')"
    )
    dirty = audit_server_api_write_toggle_exposure_and_governance_audit()
    assert dirty["summary"]["risky_enabled"] == 1
    assert dirty["summary"]["unattributed"] == 1
    assert dirty["status"] in ("warn", "fail")


def test_pillar_273_aws_posture_run_and_target_audit(tmp_path, monkeypatch):
    _, db = _boot(tmp_path, monkeypatch)
    from app.p4.grc import audit_server_aws_posture_run_failure_and_target_auth_audit

    clean = audit_server_aws_posture_run_failure_and_target_auth_audit()
    assert clean["pillar"] == "server_aws_posture_run_failure_and_target_auth_audit"
    assert clean["status"] == "pass"

    db.ex(
        "INSERT INTO aws_posture_targets (org_id, label, region, auth_mode, role_arn, external_id, enabled) "
        "VALUES (1, 'prod-acct', 'us-east-1', 'assume_role', '', '', 1)"
    )
    tid = db.q("SELECT id FROM aws_posture_targets ORDER BY id DESC LIMIT 1")[0]["id"]
    db.ex(
        "INSERT INTO aws_posture_runs (target_id, org_id, account_id, region, status, total_checks, passed, failed, critical_failed, high_failed, error) "
        "VALUES (?, 1, '123456789012', 'us-east-1', 'failed', 50, 40, 10, 2, 3, 'AccessDenied')",
        (tid,),
    )
    dirty = audit_server_aws_posture_run_failure_and_target_auth_audit()
    assert dirty["summary"]["weak_targets"] == 1
    assert dirty["summary"]["failed_runs"] == 1
    assert dirty["status"] in ("warn", "fail")


def test_pillar_274_auto_evidence_audit(tmp_path, monkeypatch):
    _, db = _boot(tmp_path, monkeypatch)
    from app.p4.grc import audit_server_auto_evidence_unlinked_and_unhashed_audit

    clean = audit_server_auto_evidence_unlinked_and_unhashed_audit()
    assert clean["pillar"] == "server_auto_evidence_unlinked_and_unhashed_audit"
    assert clean["status"] == "pass"

    db.ex(
        "INSERT INTO auto_evidence_events (org_id, event_type, source_id, controls_json, title, sha256, evidence_artifact_id, created_at) "
        "VALUES (1, 'patch_run', 'src-274', '[]', 'Nightly Patch Snapshot', '', NULL, '2026-12-25T08:00:00Z')"
    )
    dirty = audit_server_auto_evidence_unlinked_and_unhashed_audit()
    assert dirty["summary"]["unhashed_events"] == 1
    assert dirty["summary"]["unlinked_events"] == 1
    assert dirty["summary"]["unmapped_events"] == 1
    assert dirty["status"] in ("warn", "fail")


def test_pillar_275_access_review_privileged_audit(tmp_path, monkeypatch):
    _, db = _boot(tmp_path, monkeypatch)
    from app.p4.grc import audit_server_access_review_privileged_pending_and_unapplied_audit

    clean = audit_server_access_review_privileged_pending_and_unapplied_audit()
    assert clean["pillar"] == "server_access_review_privileged_pending_and_unapplied_audit"
    assert clean["status"] == "pass"

    db.ex(
        "INSERT INTO access_review_items (campaign_id, org_id, subject_type, subject_id, subject_name, principal_username, role_or_scopes, is_privileged, decision, decided_by, applied) "
        "VALUES (1, 1, 'user', 'u1', 'Ops Admin', 'svc-ops', 'admin', 1, 'pending', '', 0)"
    )
    db.ex(
        "INSERT INTO access_review_items (campaign_id, org_id, subject_type, subject_id, subject_name, principal_username, role_or_scopes, is_privileged, decision, decided_by, applied) "
        "VALUES (1, 1, 'user', 'u2', 'Former Admin', 'svc-old', 'admin', 1, 'revoke', 'svc-reviewer', 0)"
    )
    db.ex(
        "INSERT INTO access_review_items (campaign_id, org_id, subject_type, subject_id, subject_name, principal_username, role_or_scopes, is_privileged, decision, decided_by, applied) "
        "VALUES (1, 1, 'user', 'u3', 'Self Approver', 'svc-self', 'admin', 1, 'approve', 'svc-self', 1)"
    )
    dirty = audit_server_access_review_privileged_pending_and_unapplied_audit()
    assert dirty["summary"]["pending_privileged"] == 1
    assert dirty["summary"]["unapplied_revokes"] == 1
    assert dirty["summary"]["self_approvals"] == 1
    assert dirty["status"] in ("warn", "fail")


def test_enterprise_server_posture_275_pillars_and_endpoints(tmp_path, monkeypatch):
    client, _ = _boot(tmp_path, monkeypatch)
    from app.p4.grc import audit_enterprise_server_posture

    report = audit_enterprise_server_posture()
    assert report["summary"]["pillars_total"] >= 275
    names = {p["key"] for p in report["pillars"]}
    for expected in (
        "server_agency_checklist_open_findings_and_unreviewed_audit",
        "server_api_write_toggle_exposure_and_governance_audit",
        "server_aws_posture_run_failure_and_target_auth_audit",
        "server_auto_evidence_unlinked_and_unhashed_audit",
        "server_access_review_privileged_pending_and_unapplied_audit",
    ):
        assert expected in names

    for ep in (
        "/api/v1/compliance/server-agency-checklist-open-findings-and-unreviewed-audit",
        "/api/v1/compliance/server-api-write-toggle-exposure-and-governance-audit",
        "/api/v1/compliance/server-aws-posture-run-failure-and-target-auth-audit",
        "/api/v1/compliance/server-auto-evidence-unlinked-and-unhashed-audit",
        "/api/v1/compliance/server-access-review-privileged-pending-and-unapplied-audit",
    ):
        r_json = client.get(ep)
        assert r_json.status_code == 200
        assert "findings" in r_json.json()
        r_md = client.get(f"{ep}?format=md")
        assert r_md.status_code == 200
        assert "#" in r_md.text
