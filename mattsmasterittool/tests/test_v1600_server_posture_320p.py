"""v16.0.0-beta.1: 320-Pillar Enterprise Server Posture Milestone (Pillars 311-320)."""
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
    db_file = tmp_path / "test_320p.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})
    db.init()
    yield TestClient(app), db


ROUTES_311_320 = [
    "/api/v1/compliance/server-agent-script-sha256-and-timeout-audit",
    "/api/v1/compliance/server-mcp-audit-log-errors-and-denials-audit",
    "/api/v1/compliance/server-policy-diff-run-regressions-and-risk-audit",
    "/api/v1/compliance/server-pia-review-event-actor-and-trail-audit",
    "/api/v1/compliance/server-risk-waiver-event-audit-trail-audit",
    "/api/v1/compliance/server-ssp-narrative-revision-governance-audit",
    "/api/v1/compliance/server-ssp-system-profile-boundary-and-isso-audit",
    "/api/v1/compliance/server-training-import-run-sha256-and-skips-audit",
    "/api/v1/compliance/server-vendor-risk-review-evidence-and-score-audit",
    "/api/v1/compliance/server-agency-checklist-sha256-and-mapping-audit",
]


def test_enterprise_server_posture_320_pillars_and_endpoints(client):
    c, _ = client
    from app.p4.grc import audit_enterprise_server_posture
    report = audit_enterprise_server_posture()
    assert report["summary"]["pillars_total"] == 320
    for route in ROUTES_311_320:
        r = c.get(route)
        assert r.status_code == 200, f"{route} failed: {r.status_code} {r.text}"
        body = r.json()
        assert "pillar" in body and "score" in body and "findings" in body
        rmd = c.get(route + "?format=md")
        assert rmd.status_code == 200 and "# " in rmd.text


def test_pillar_311_agent_script_sha256_and_timeout(client):
    _, db = client
    db.ex(
        "INSERT INTO agent_scripts(org_id, slug, name, platform, category, risk_tier, description, body, sha256, timeout_sec, created_by, created_ts, updated_ts) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (1, "fix-net", "Fix Net", "linux", "net", "critical", "", "echo ok", "short", 900, "svc-ops", 1700000000, 1700000000),
    )
    from app.p4.grc import audit_server_agent_script_sha256_and_timeout_audit
    codes = {f["code"] for f in audit_server_agent_script_sha256_and_timeout_audit()["findings"]}
    assert "AGENT_SCRIPT_SHA256_MISSING" in codes
    assert "AGENT_SCRIPT_TIMEOUT_OUT_OF_BOUNDS" in codes
    assert "AGENT_SCRIPT_HIGH_RISK_UNDOCUMENTED" in codes


def test_pillar_312_mcp_audit_log_errors_and_denials(client):
    _, db = client
    db.ex(
        "INSERT INTO mcp_audit_log(org_id, direction, actor, tool_name, status, detail, created_at) VALUES (?,?,?,?,?,?,?)",
        (1, "inbound", "", "delete_asset", "denied", "policy block", "2026-01-01T00:00:00Z"),
    )
    from app.p4.grc import audit_server_mcp_audit_log_errors_and_denials_audit
    codes = {f["code"] for f in audit_server_mcp_audit_log_errors_and_denials_audit()["findings"]}
    assert "MCP_AUDIT_ACTOR_MISSING" in codes
    assert "MCP_AUDIT_EXECUTION_DENIED_OR_ERROR" in codes


def test_pillar_313_policy_diff_run_regressions(client):
    _, db = client
    db.ex(
        "INSERT INTO policy_diff_runs(run_id, org_id, device_name, vendor, verdict, new_exposures_count, new_regressions_count, risk_delta, created_at) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        ("run-1", 1, "edge-01", "generic", "fail", 2, 1, 15.0, "2026-01-01T00:00:00Z"),
    )
    from app.p4.grc import audit_server_policy_diff_run_regressions_and_risk_audit
    codes = {f["code"] for f in audit_server_policy_diff_run_regressions_and_risk_audit()["findings"]}
    assert "POLICY_DIFF_NEW_EXPOSURES" in codes
    assert "POLICY_DIFF_REGRESSIONS" in codes
    assert "POLICY_DIFF_RISK_INCREASED" in codes


def test_pillar_314_pia_review_event_actor(client):
    _, db = client
    db.ex(
        "INSERT INTO pia_review_events(pia_id, org_id, event_type, actor, details, created_at) VALUES (?,?,?,?,?,?)",
        (1, 1, "rejected", "", "", "2026-01-01T00:00:00Z"),
    )
    from app.p4.grc import audit_server_pia_review_event_actor_and_trail_audit
    codes = {f["code"] for f in audit_server_pia_review_event_actor_and_trail_audit()["findings"]}
    assert "PIA_EVENT_ACTOR_MISSING" in codes
    assert "PIA_ADVERSE_EVENT_UNDOCUMENTED" in codes


def test_pillar_315_risk_waiver_event_trail(client):
    _, db = client
    db.ex(
        "INSERT INTO risk_waiver_events(waiver_id, org_id, event_type, actor, details, created_at) VALUES (?,?,?,?,?,?)",
        (1, 1, "revoked", "", "", "2026-01-01T00:00:00Z"),
    )
    from app.p4.grc import audit_server_risk_waiver_event_audit_trail_audit
    codes = {f["code"] for f in audit_server_risk_waiver_event_audit_trail_audit()["findings"]}
    assert "RISK_WAIVER_EVENT_ACTOR_MISSING" in codes
    assert "RISK_WAIVER_EVENT_DETAILS_MISSING" in codes


def test_pillar_316_ssp_narrative_revision_governance(client):
    _, db = client
    db.ex(
        "INSERT INTO ssp_narrative_revisions(narrative_id, org_id, control_id, version, implementation_status, origination, responsible_roles, inherited_provider, narrative_text, edited_by, edited_at, change_summary, idem_key) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (1, 1, "AC-2", 1, "implemented", "system", "", "", "", "svc-ops", "2026-01-01T00:00:00Z", "", "k1"),
    )
    from app.p4.grc import audit_server_ssp_narrative_revision_governance_audit
    codes = {f["code"] for f in audit_server_ssp_narrative_revision_governance_audit()["findings"]}
    assert "SSP_NARRATIVE_TEXT_EMPTY" in codes
    assert "SSP_NARRATIVE_ROLES_MISSING" in codes
    assert "SSP_NARRATIVE_CHANGE_SUMMARY_MISSING" in codes


def test_pillar_317_ssp_system_profile_boundary(client):
    _, db = client
    db.ex(
        "INSERT INTO ssp_system_profiles(org_id, system_name, impact_level, authorization_boundary, system_owner, isso_owner, updated_by, updated_at) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (1, "Core-Portal", "", "", "", "", "svc-ops", "2026-01-01T00:00:00Z"),
    )
    from app.p4.grc import audit_server_ssp_system_profile_boundary_and_isso_audit
    codes = {f["code"] for f in audit_server_ssp_system_profile_boundary_and_isso_audit()["findings"]}
    assert "SSP_IMPACT_LEVEL_MISSING" in codes
    assert "SSP_AUTH_BOUNDARY_MISSING" in codes
    assert "SSP_OWNER_OR_ISSO_MISSING" in codes


def test_pillar_318_training_import_run_sha256(client):
    _, db = client
    db.ex(
        "INSERT INTO training_import_runs(org_id, filename, rows_imported, rows_skipped, sha256, actor, created_at) VALUES (?,?,?,?,?,?,?)",
        (1, "q1.csv", 10, 2, "", "", "2026-01-01T00:00:00Z"),
    )
    from app.p4.grc import audit_server_training_import_run_sha256_and_skips_audit
    codes = {f["code"] for f in audit_server_training_import_run_sha256_and_skips_audit()["findings"]}
    assert "TRAINING_IMPORT_SHA256_MISSING" in codes
    assert "TRAINING_IMPORT_ACTOR_MISSING" in codes
    assert "TRAINING_IMPORT_ROWS_SKIPPED" in codes


def test_pillar_319_vendor_risk_review_evidence(client):
    _, db = client
    db.ex(
        "INSERT INTO vendor_risk_reviews(org_id, vendor_id, reviewer, decision, risk_score, findings_summary, evidence_sha256, created_at) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (1, 1, "svc-ops", "escalate", 85, "open gaps", "", "2026-01-01T00:00:00Z"),
    )
    from app.p4.grc import audit_server_vendor_risk_review_evidence_and_score_audit
    codes = {f["code"] for f in audit_server_vendor_risk_review_evidence_and_score_audit()["findings"]}
    assert "VENDOR_REVIEW_HIGH_RISK" in codes
    assert "VENDOR_REVIEW_EVIDENCE_MISSING" in codes


def test_pillar_320_agency_checklist_sha256(client):
    _, db = client
    db.ex(
        "INSERT INTO agency_checklists(org_id, name, agency_label, sha256, imported_by, imported_at, item_count) VALUES (?,?,?,?,?,?,?)",
        (1, "Fed-Baseline", "Agency-A", "", "", "2026-01-01T00:00:00Z", 0),
    )
    from app.p4.grc import audit_server_agency_checklist_sha256_and_mapping_audit
    codes = {f["code"] for f in audit_server_agency_checklist_sha256_and_mapping_audit()["findings"]}
    assert "AGENCY_CHECKLIST_SHA256_MISSING" in codes
    assert "AGENCY_CHECKLIST_EMPTY" in codes
    assert "AGENCY_CHECKLIST_IMPORTER_MISSING" in codes
