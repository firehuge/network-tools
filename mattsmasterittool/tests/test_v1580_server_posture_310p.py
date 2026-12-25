"""v15.7.0-beta.1: 310-Pillar Enterprise Server Posture Milestone (Pillars 301-310)."""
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
    db_file = tmp_path / "test_310p.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})
    db.init()
    c = TestClient(app)
    r = c.post("/api/auth/setup", json={"username": "svc-ops", "password": "TestPassword!2026"})
    if r.status_code not in (200, 201):
        c.post("/api/auth/login", json={"username": "svc-ops", "password": "TestPassword!2026"})
    yield c, db


ROUTES_301_310 = [
    "/api/v1/compliance/server-config-baseline-pinning-and-attestation-audit",
    "/api/v1/compliance/server-config-baseline-drift-ack-hygiene-audit",
    "/api/v1/compliance/server-ir-runbook-steps-and-ownership-audit",
    "/api/v1/compliance/server-ir-exercise-aar-and-evidence-hash-audit",
    "/api/v1/compliance/server-mcp-inbound-readonly-and-allowlist-audit",
    "/api/v1/compliance/server-mcp-inbound-token-expiry-and-scope-audit",
    "/api/v1/compliance/server-mcp-outbound-server-tls-and-auth-audit",
    "/api/v1/compliance/server-mcp-pull-run-failure-and-error-audit",
    "/api/v1/compliance/server-seg-matrix-policy-rationale-and-ports-audit",
    "/api/v1/compliance/server-seg-matrix-audit-verdict-and-evidence-audit",
]


def test_enterprise_server_posture_310_pillars_and_endpoints(client):
    c, _ = client
    from app.p4.grc import audit_enterprise_server_posture
    report = audit_enterprise_server_posture()
    assert report["summary"]["pillars_total"] == 310
    for route in ROUTES_301_310:
        r = c.get(route)
        assert r.status_code == 200, f"{route} failed: {r.status_code} {r.text}"
        body = r.json()
        assert "pillar" in body and "score" in body and "findings" in body
        rmd = c.get(route + "?format=md")
        assert rmd.status_code == 200 and "# " in rmd.text


def test_pillar_301_config_baseline_pinning(client):
    _, db = client
    db.ex(
        "INSERT INTO config_baselines(org_id, name, pinned_sha256, owner_name, review_cadence_days, last_attested_at, status, created_at, updated_at) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (1, "rocky9-base", "short", "", 180, "", "active", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
    )
    from app.p4.grc import audit_server_config_baseline_pinning_and_attestation_audit
    res = audit_server_config_baseline_pinning_and_attestation_audit()
    codes = {f["code"] for f in res["findings"]}
    assert "CONFIG_BASELINE_PIN_MISSING" in codes
    assert "CONFIG_BASELINE_OWNER_MISSING" in codes
    assert "CONFIG_BASELINE_CADENCE_EXCESSIVE" in codes
    assert "CONFIG_BASELINE_UNATTESTED" in codes


def test_pillar_302_config_baseline_drift_ack(client):
    _, db = client
    db.ex(
        "INSERT INTO config_baseline_checks(org_id, baseline_id, observed_sha256, drift_status, ack_reason, ack_by, checked_at) "
        "VALUES (?,?,?,?,?,?,?)",
        (1, 1, "", "drifted", "", "", "2026-01-01T00:00:00Z"),
    )
    from app.p4.grc import audit_server_config_baseline_drift_ack_hygiene_audit
    res = audit_server_config_baseline_drift_ack_hygiene_audit()
    codes = {f["code"] for f in res["findings"]}
    assert "CONFIG_BASELINE_CHECK_HASH_MISSING" in codes
    assert "CONFIG_BASELINE_DRIFT_UNACKED" in codes


def test_pillar_303_ir_runbook_completeness(client):
    _, db = client
    db.ex(
        "INSERT INTO ir_runbooks(org_id, title, severity, owner, description, steps_json, created_at, updated_at) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (1, "Ransomware Containment", "critical", "", "", "[]", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
    )
    from app.p4.grc import audit_server_ir_runbook_steps_and_ownership_audit
    res = audit_server_ir_runbook_steps_and_ownership_audit()
    codes = {f["code"] for f in res["findings"]}
    assert "IR_RUNBOOK_OWNER_MISSING" in codes
    assert "IR_RUNBOOK_STEPS_EMPTY" in codes


def test_pillar_304_ir_exercise_aar_and_evidence(client):
    _, db = client
    db.ex(
        "INSERT INTO ir_exercises(org_id, runbook_id, title, dfars_72h_applicable, started_at, dfars_deadline_at, status, aar_summary, report_sha256, updated_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?)",
        (1, 1, "Q4 Tabletop", 1, "2026-01-01T00:00:00Z", "", "completed", "", "", "2026-01-01T00:00:00Z"),
    )
    from app.p4.grc import audit_server_ir_exercise_aar_and_evidence_hash_audit
    res = audit_server_ir_exercise_aar_and_evidence_hash_audit()
    codes = {f["code"] for f in res["findings"]}
    assert "IR_EXERCISE_DFARS_DEADLINE_MISSING" in codes
    assert "IR_EXERCISE_AAR_MISSING" in codes
    assert "IR_EXERCISE_EVIDENCE_MISSING" in codes


def test_pillar_305_mcp_inbound_readonly_and_allowlist(client):
    _, db = client
    db.ex(
        "INSERT OR REPLACE INTO mcp_inbound_config(org_id, enabled, read_only, allowed_tools_json, updated_at) "
        "VALUES (?,?,?,?,?)",
        (1, 1, 0, '["*"]', "2026-01-01T00:00:00Z"),
    )
    from app.p4.grc import audit_server_mcp_inbound_readonly_and_allowlist_audit
    res = audit_server_mcp_inbound_readonly_and_allowlist_audit()
    codes = {f["code"] for f in res["findings"]}
    assert "MCP_INBOUND_WRITE_EXPOSED" in codes
    assert "MCP_INBOUND_ALLOWLIST_UNRESTRICTED" in codes


def test_pillar_306_mcp_inbound_token_expiry_and_scope(client):
    _, db = client
    db.ex(
        "INSERT INTO mcp_inbound_tokens(org_id, label, token_prefix, token_hash, scopes, revoked, expires_at, created_by, created_at) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (1, "ci-mcp", "mcp_1", "hash1", "admin,write", 0, "", "svc-ops", "2026-01-01T00:00:00Z"),
    )
    from app.p4.grc import audit_server_mcp_inbound_token_expiry_and_scope_audit
    res = audit_server_mcp_inbound_token_expiry_and_scope_audit()
    codes = {f["code"] for f in res["findings"]}
    assert "MCP_TOKEN_NO_EXPIRY" in codes
    assert "MCP_TOKEN_PRIVILEGED_SCOPE" in codes


def test_pillar_307_mcp_outbound_server_tls_and_auth(client):
    _, db = client
    db.ex(
        "INSERT INTO mcp_outbound_servers(org_id, name, endpoint_url, auth_type, enabled, last_status) "
        "VALUES (?,?,?,?,?,?)",
        (1, "legacy-mcp", "http://192.0.2.50:8080/mcp", "none", 1, "error"),
    )
    from app.p4.grc import audit_server_mcp_outbound_server_tls_and_auth_audit
    res = audit_server_mcp_outbound_server_tls_and_auth_audit()
    codes = {f["code"] for f in res["findings"]}
    assert "MCP_OUTBOUND_CLEARTEXT_TRANSPORT" in codes
    assert "MCP_OUTBOUND_UNAUTHENTICATED" in codes
    assert "MCP_OUTBOUND_SYNC_FAILED" in codes


def test_pillar_308_mcp_pull_run_failure(client):
    _, db = client
    db.ex(
        "INSERT INTO mcp_pull_runs(org_id, server_id, tool_name, status, error_msg, created_by, created_at) "
        "VALUES (?,?,?,?,?,?,?)",
        (1, 1, "sync_opps", "error", "upstream 502", "svc-ops", "2026-01-01T00:00:00Z"),
    )
    from app.p4.grc import audit_server_mcp_pull_run_failure_and_error_audit
    res = audit_server_mcp_pull_run_failure_and_error_audit()
    codes = {f["code"] for f in res["findings"]}
    assert "MCP_PULL_RUN_FAILED" in codes


def test_pillar_309_seg_matrix_policy_rationale_and_ports(client):
    _, db = client
    db.ex(
        "INSERT INTO seg_matrix_policies(org_id, src_zone, dst_zone, action, allowed_ports, rationale, enabled, updated_at) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (1, "app", "db", "allow", "*", "", 1, "2026-01-01T00:00:00Z"),
    )
    from app.p4.grc import audit_server_seg_matrix_policy_rationale_and_ports_audit
    res = audit_server_seg_matrix_policy_rationale_and_ports_audit()
    codes = {f["code"] for f in res["findings"]}
    assert "SEG_MATRIX_WILDCARD_ALLOW_PORTS" in codes
    assert "SEG_MATRIX_RATIONALE_MISSING" in codes


def test_pillar_310_seg_matrix_audit_verdict_and_evidence(client):
    _, db = client
    db.ex(
        "INSERT INTO seg_matrix_audits(org_id, policy_count, devices_audited, rules_evaluated, violations_count, verdict, report_sha256, created_by, created_at) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (1, 10, 4, 120, 3, "fail", "", "svc-ops", "2026-01-01T00:00:00Z"),
    )
    from app.p4.grc import audit_server_seg_matrix_audit_verdict_and_evidence_audit
    res = audit_server_seg_matrix_audit_verdict_and_evidence_audit()
    codes = {f["code"] for f in res["findings"]}
    assert "SEG_MATRIX_AUDIT_VIOLATIONS" in codes
    assert "SEG_MATRIX_AUDIT_EVIDENCE_MISSING" in codes
