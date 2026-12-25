"""Tests for 225-Pillar Enterprise Server Posture Milestone (Pillars 221-225)."""
from datetime import date, timedelta
from fastapi.testclient import TestClient


def _boot(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_225p.db"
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
            m.init()
    from app.main import app
    from app.p4 import tenancy
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope=None: {"user": "svc-ops", "role": "admin", "scopes": ["*"]})
    return TestClient(app), db


def test_v1310_server_posture_225p_milestone(tmp_path, monkeypatch):
    client, db = _boot(tmp_path, monkeypatch)
    past = (date.today() - timedelta(days=10)).isoformat()

    # Pillar 221
    db.ex("INSERT INTO webhooks (id, url, secret_enc, events, active) VALUES (921, 'http://192.0.2.50/hook', '', '', 1)")

    # Pillar 222
    db.ex("INSERT INTO maint_windows (id, name, scope, asset_ids, start, end, enabled, reason, who) VALUES (922, 'Patch Sun', 'assets', '', '2026-12-26T04:00', '2026-12-26T02:00', 1, '', '')")

    # Pillar 223 + 225
    db.ex("INSERT INTO charge_codes (id, org_id, code, valid_to, status, contract_id, billable) VALUES (923, 1, 'CC-EXP-923', ?, 'active', NULL, 1)", (past,))
    db.ex("INSERT INTO projects (id, name, owner, sponsor, finish, status, budget_total, closed_ts, charge_code_id) VALUES (925, 'DC Refresh', '', '', ?, 'Active', 75000.0, '', 923)", (past,))

    # Pillar 224
    db.ex("INSERT INTO audit (id, who, action, hash, outcome, src_ip) VALUES (924, '', 'login.failed', '', 'failed', '')")

    endpoints = [
        ("/api/v1/compliance/server-webhook-security-and-tls-audit", "WEBHOOK_CLEARTEXT_HTTP_ENDPOINT"),
        ("/api/v1/compliance/server-maint-window-governance-audit", "MAINT_WINDOW_INVALID_TIME_RANGE"),
        ("/api/v1/compliance/server-charge-code-billing-and-expiry-audit", "ACTIVE_PROJECT_ON_EXPIRED_CHARGE_CODE"),
        ("/api/v1/compliance/server-audit-hash-chain-and-auth-failures-audit", "AUDIT_LOG_MISSING_INTEGRITY_HASH"),
        ("/api/v1/compliance/server-project-schedule-budget-health-audit", "ACTIVE_PROJECT_SCHEDULE_SLIP"),
    ]
    for url, expected_code in endpoints:
        r = client.get(url)
        assert r.status_code == 200, url
        body = r.json()
        codes = {f["code"] for f in body["findings"]}
        assert expected_code in codes, (url, codes)
        assert body["score"] < 100
        rmd = client.get(url + "?format=md")
        assert rmd.status_code == 200
        assert expected_code in rmd.text

    from app.p4 import grc
    data = grc.audit_enterprise_server_posture()
    assert len(data["pillars"]) >= 225
    keys = {p["key"] for p in data["pillars"]}
    for k in (
        "server_webhook_security_and_tls_audit",
        "server_maint_window_governance_audit",
        "server_charge_code_billing_and_expiry_audit",
        "server_audit_hash_chain_and_auth_failures_audit",
        "server_project_schedule_budget_health_audit",
    ):
        assert k in keys
