"""Tests for 245-Pillar Enterprise Server Posture Milestone (Pillars 241-245)."""
from fastapi.testclient import TestClient


def _boot(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_245p.db"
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


def test_server_posture_245p_milestone(tmp_path, monkeypatch):
    client, db = _boot(tmp_path, monkeypatch)

    db.ex(
        "INSERT INTO vault_creds (id, name, kind, username, sudo, rotate_days, rotation_due, checkout_required, rotate_on_checkin, org_id) "
        "VALUES (941, 'root-prod-ssh', 'ssh', 'svc-ops', 1, 0, '2025-01-01', 0, 0, 1)"
    )
    db.ex(
        "INSERT INTO agent_local_certs (id, org_id, asset_id, path, subject, issuer, not_after, days_left, collected_ts) "
        "VALUES (942, 1, 942, '/etc/ssl/app.pem', 'CN=app.example.invalid', 'CN=app.example.invalid', '2025-06-01', -10, '2026-12-25T00:00:00Z')"
    )
    db.ex(
        "INSERT INTO agent_script_jobs (id, org_id, asset_id, script_id, script_slug, script_name, platform, risk_tier, script_sha256, script_body, timeout_sec, reason, ticket_ref, status, requested_by, requested_ts, approved_by, exit_code) "
        "VALUES (943, 1, 943, 1, 'kernel-tune', 'Kernel Tune', 'linux', 'high', 'deadbeef', 'sysctl -a', 60, 'perf', '', 'failed', 'svc-ops', '2026-12-25T00:00:00Z', 'svc-ops', 1)"
    )
    db.ex(
        "INSERT INTO asset_patch_status (asset_id, os_family, os_name, os_version, pending_total, pending_security, pending_error, reboot_required) "
        "VALUES (944, 'linux', 'Ubuntu', '24.04', 12, 6, 'apt repo timeout', 1)"
    )
    db.ex(
        "INSERT INTO access_review_campaigns (id, org_id, title, cadence, due_date, status, created_by, created_at, report_sha256) "
        "VALUES (945, 1, 'Q4 Privileged Admin Review', 'quarterly', '2026-01-15', 'open', 'svc-ops', '2026-01-01T00:00:00Z', '')"
    )

    from app.p4 import grc
    data = grc.audit_enterprise_server_posture()
    assert len(data["pillars"]) == 245

    paths = [
        ("/api/v1/compliance/server-vault-credential-rotation-and-sudo-pam-audit", "VAULT_CRED_ROTATION_OVERDUE"),
        ("/api/v1/compliance/server-agent-local-cert-expiry-and-selfsigned-audit", "AGENT_LOCAL_CERT_EXPIRED"),
        ("/api/v1/compliance/server-agent-script-job-approval-and-failure-audit", "AGENT_SCRIPT_MISSING_DUAL_APPROVAL"),
        ("/api/v1/compliance/server-host-security-patch-backlog-and-reboot-audit", "HOST_SECURITY_PATCH_BACKLOG"),
        ("/api/v1/compliance/server-access-review-campaign-overdue-and-attestation-audit", "ACCESS_REVIEW_CAMPAIGN_OVERDUE"),
    ]
    for path, expected_code in paths:
        jr = client.get(path)
        assert jr.status_code == 200, f"{path} failed: {jr.text}"
        body = jr.json()
        codes = [f["code"] for f in body["findings"]]
        assert expected_code in codes, f"{path} missing {expected_code}: {codes}"
        mr = client.get(f"{path}?format=md")
        assert mr.status_code == 200
        assert "# " in mr.text
