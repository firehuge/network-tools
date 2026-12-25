"""Tests for 230-Pillar Enterprise Server Posture Milestone (Pillars 226-230)."""
from datetime import date, timedelta
from fastapi.testclient import TestClient


def _boot(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_230p.db"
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


def test_v1320_server_posture_230p_milestone(tmp_path, monkeypatch):
    client, db = _boot(tmp_path, monkeypatch)
    past = (date.today() - timedelta(days=4)).isoformat()

    # Pillar 226
    db.ex("INSERT INTO pam_checkouts (id, cred_id, who, reason, ticket_id, due_ts, in_ts, status, reveals) VALUES (926, 1, 'svc-ops', '', NULL, ?, '', 'open', 6)", (past,))

    # Pillar 227
    db.ex("INSERT INTO api_tokens (token_hash, name, scopes, exp, allow_ips, revoked) VALUES ('deadbeef927', 'ci-wildcard', '*', 1000000000, '', 0)")

    # Pillar 228
    db.ex("INSERT INTO user_sessions (sid, uid, role, locked_at, ip, ua, state, ended) VALUES ('sid928abc', 1, 'admin', '2026-12-20T00:00:00Z', '', '', 'active', '')")

    # Pillar 229
    db.ex("INSERT INTO backup_runs (id, job_id, ts, status, detail) VALUES (929, 1, '2026-12-25T01:00:00Z', 'failed', '')")

    # Pillar 230
    db.ex("INSERT INTO fim_events (id, host_id, path, change, critical, status, who, reviewed) VALUES (930, 1, '/etc/sudoers', 'modified', 1, 'open', '', 0)")

    endpoints = [
        ("/api/v1/compliance/server-pam-checkout-overdue-and-ticket-audit", "PAM_CHECKOUT_OVERDUE_ACTIVE"),
        ("/api/v1/compliance/server-api-token-expiry-and-wildcard-scope-audit", "API_TOKEN_WILDCARD_SCOPE"),
        ("/api/v1/compliance/server-session-hijack-and-stale-admin-audit", "ADMIN_SESSION_MISSING_IP_OR_UA"),
        ("/api/v1/compliance/server-backup-run-failure-and-detail-audit", "BACKUP_RUN_EXECUTION_FAILED"),
        ("/api/v1/compliance/server-fim-critical-unreviewed-drift-audit", "FIM_CRITICAL_CHANGE_UNREVIEWED"),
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
    assert len(data["pillars"]) >= 230
    keys = {p["key"] for p in data["pillars"]}
    for k in (
        "server_pam_checkout_overdue_and_ticket_audit",
        "server_api_token_expiry_and_wildcard_scope_audit",
        "server_session_hijack_and_stale_admin_audit",
        "server_backup_run_failure_and_detail_audit",
        "server_fim_critical_unreviewed_drift_audit",
    ):
        assert k in keys
