"""Unit tests for v14.5.0 265-Pillar Enterprise Server Posture Milestone (Pillars 261-265)."""
import datetime as _dt
import time as _time
from fastapi.testclient import TestClient


def _boot(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_265p.db"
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


def test_pillar_261_backup_restore_dr_test_audit(tmp_path, monkeypatch):
    _, db = _boot(tmp_path, monkeypatch)
    from app.p4.grc import audit_server_backup_restore_dr_test_audit

    clean = audit_server_backup_restore_dr_test_audit()
    assert clean["pillar"] == "server_backup_restore_dr_test_audit"
    assert clean["status"] == "pass"

    now_iso = _dt.datetime.now(_dt.timezone.utc).isoformat()
    db.ex(
        "INSERT OR REPLACE INTO backup_restore_schedules (org_id, enabled, cadence, alert_on_failure, last_run_at, last_status) "
        "VALUES (1, 0, 'disabled', 0, '', 'failed')"
    )
    db.ex(
        "INSERT INTO backup_restore_tests (org_id, backup_name, status, integrity_ok, parity_status, audit_chain_status, created_at) "
        "VALUES (1, 'nightly-2026-12-25.db', 'failed', 0, 'fail', 'broken', ?)",
        (now_iso,),
    )
    dirty = audit_server_backup_restore_dr_test_audit()
    assert dirty["summary"]["disabled_schedules"] == 1
    assert dirty["summary"]["failed_tests"] == 1
    assert dirty["status"] in ("warn", "fail")


def test_pillar_262_ansible_runner_execution_audit(tmp_path, monkeypatch):
    _, db = _boot(tmp_path, monkeypatch)
    from app.p4.grc import audit_server_ansible_runner_execution_and_drift_audit

    clean = audit_server_ansible_runner_execution_and_drift_audit()
    assert clean["pillar"] == "server_ansible_runner_execution_and_drift_audit"
    assert clean["status"] == "pass"

    now_iso = _dt.datetime.now(_dt.timezone.utc).isoformat()
    db.ex(
        "INSERT INTO ansible_runner_runs (org_id, playbook, status, rc, target_count, check_mode, actor, started_at, finished_at) "
        "VALUES (1, 'harden-linux.yml', 'failed', 2, 4, 0, 'svc-ops', ?, ?)",
        (now_iso, now_iso),
    )
    dirty = audit_server_ansible_runner_execution_and_drift_audit()
    assert dirty["summary"]["failed_runs"] == 1
    assert dirty["status"] in ("warn", "fail")


def test_pillar_263_audit_pbc_overdue_audit(tmp_path, monkeypatch):
    _, db = _boot(tmp_path, monkeypatch)
    from app.p4.grc import audit_server_audit_pbc_overdue_and_window_readiness_audit

    clean = audit_server_audit_pbc_overdue_and_window_readiness_audit()
    assert clean["pillar"] == "server_audit_pbc_overdue_and_window_readiness_audit"
    assert clean["status"] == "pass"

    db.ex(
        "INSERT INTO audit_window (org_id, title, starts_at, ends_at, status) "
        "VALUES (1, 'FY26 Annual Audit', '2026-01-01', '2026-12-31', 'open')"
    )
    wid = db.q("SELECT id FROM audit_window ORDER BY id DESC LIMIT 1")[0]["id"]
    db.ex(
        "INSERT INTO audit_pbc_item (window_id, org_id, ref_code, title, control_id, owner_username, due_date, status, evidence_artifact_id) "
        "VALUES (?, 1, 'PBC-101', 'Access Review Evidence', 'AC-2', '', '2025-01-15', 'submitted', NULL)",
        (wid,),
    )
    dirty = audit_server_audit_pbc_overdue_and_window_readiness_audit()
    assert dirty["summary"]["overdue_items"] == 1
    assert dirty["summary"]["missing_evidence"] == 1
    assert dirty["summary"]["unassigned_items"] == 1
    assert dirty["status"] in ("warn", "fail")


def test_pillar_264_auth_lockout_and_stepup_audit(tmp_path, monkeypatch):
    _, db = _boot(tmp_path, monkeypatch)
    from app.p4.grc import audit_server_auth_lockout_and_stepup_failure_audit

    clean = audit_server_auth_lockout_and_stepup_failure_audit()
    assert clean["pillar"] == "server_auth_lockout_and_stepup_failure_audit"
    assert clean["status"] == "pass"

    now_ep = _time.time()
    db.ex(
        "INSERT OR REPLACE INTO auth_lock (scope, k, until, strikes, created, reason) "
        "VALUES ('ip', '192.0.2.44', ?, 6, ?, 'brute_force')",
        (now_ep + 3600, now_ep),
    )
    for i in range(4):
        db.ex("INSERT INTO ad_stepup_fail (username, ts) VALUES ('svc-ops', ?)", (f"2026-12-25T08:0{i}:00Z",))
    dirty = audit_server_auth_lockout_and_stepup_failure_audit()
    assert dirty["summary"]["active_locks"] == 1
    assert dirty["summary"]["repeat_stepup_users"] == 1
    assert dirty["status"] in ("warn", "fail")


def test_pillar_265_vuln_scanner_target_and_high_cvss_audit(tmp_path, monkeypatch):
    _, db = _boot(tmp_path, monkeypatch)
    from app.p4.grc import audit_server_vuln_scanner_target_and_high_cvss_audit

    clean = audit_server_vuln_scanner_target_and_high_cvss_audit()
    assert clean["pillar"] == "server_vuln_scanner_target_and_high_cvss_audit"
    assert clean["status"] == "pass"

    db.ex(
        "INSERT INTO vs_targets (asset_id, host, cred_id, enabled, os, last_scan, last_status, pkg_count) "
        "VALUES (1, '198.51.100.25', 1, 1, 'ubuntu', '2025-01-01T00:00:00Z', 'failed', 120)"
    )
    db.ex(
        "INSERT INTO vs_vuln (id, cves, vector, cvss, summary, fixed, ts) "
        "VALUES ('OSV-2026-9999', 'CVE-2026-9999', 'CVSS:3.1/AV:N', 9.8, 'Synthetic critical test vuln', '1.2.4', 1766650000.0)"
    )
    dirty = audit_server_vuln_scanner_target_and_high_cvss_audit()
    assert dirty["summary"]["failed_targets"] == 1
    assert dirty["summary"]["critical_vulns"] == 1
    assert dirty["status"] in ("warn", "fail")


def test_enterprise_server_posture_265_pillars_and_endpoints(tmp_path, monkeypatch):
    client, _ = _boot(tmp_path, monkeypatch)
    from app.p4.grc import audit_enterprise_server_posture

    report = audit_enterprise_server_posture()
    assert report["summary"]["pillars_total"] == 265
    names = {p["key"] for p in report["pillars"]}
    for expected in (
        "server_backup_restore_dr_test_audit",
        "server_ansible_runner_execution_and_drift_audit",
        "server_audit_pbc_overdue_and_window_readiness_audit",
        "server_auth_lockout_and_stepup_failure_audit",
        "server_vuln_scanner_target_and_high_cvss_audit",
    ):
        assert expected in names

    for ep in (
        "/api/v1/compliance/server-backup-restore-dr-test-audit",
        "/api/v1/compliance/server-ansible-runner-execution-and-drift-audit",
        "/api/v1/compliance/server-audit-pbc-overdue-and-window-readiness-audit",
        "/api/v1/compliance/server-auth-lockout-and-stepup-failure-audit",
        "/api/v1/compliance/server-vuln-scanner-target-and-high-cvss-audit",
    ):
        r_json = client.get(ep)
        assert r_json.status_code == 200
        assert "findings" in r_json.json()
        r_md = client.get(f"{ep}?format=md")
        assert r_md.status_code == 200
        assert "#" in r_md.text
