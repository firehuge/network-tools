"""Tests for 190-Pillar Enterprise Server Posture Milestone (Pillars 186-190)."""
from datetime import date, timedelta
from fastapi.testclient import TestClient


def _boot(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_190p.db"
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


def test_v1220_server_posture_190p_milestone(tmp_path, monkeypatch):
    client, db = _boot(tmp_path, monkeypatch)
    past = (date.today() - timedelta(days=10)).isoformat()
    soon = (date.today() + timedelta(days=15)).isoformat()

    db.ex("INSERT INTO changes (id, title, change_type, risk, status, backout) VALUES (1, 'Kernel upgrade', 'emergency', 'high', 'Approved', '')")
    db.ex("INSERT INTO change_approvals (change_id, step, group_name, decision) VALUES (1, 1, 'CAB', 'Pending')")
    db.ex("INSERT INTO ansible_jobs (change_id, playbook, status) VALUES (1, 'patch-rhel.yml', 'Failed')")

    db.ex("INSERT INTO controls (id, framework, control_id, title, severity, ansible_hook) VALUES (1, 'CIS', 'CIS-1.1', 'SSH Root Login', 'high', '')")
    db.ex("INSERT INTO compliance (asset_id, control_pk, status) VALUES (10, 1, 'Fail')")
    db.ex("INSERT INTO findings (asset_id, source, title, severity, status, solution) VALUES (10, 'trivy', 'OpenSSL RCE', 'critical', 'open', '')")

    db.ex("INSERT INTO contracts (name, vendor, category, cost, renewal_date, owner) VALUES ('Support Gold', 'Acme', 'Hardware', 50000.0, ?, '')", (soon,))
    db.ex("INSERT INTO vendors (name, portal_url, phone, email) VALUES ('Acme', '', '', '')")
    db.ex("INSERT INTO budgets (fy, category, amount) VALUES (2026, 'Hardware', 25000.0)")

    db.ex("INSERT INTO projects (id, name, owner, finish, status) VALUES (1, 'DC Migration', '', ?, 'Active')", (past,))
    db.ex("INSERT INTO tasks (project_id, name, finish, pct) VALUES (1, 'Rack servers', ?, 40)", (past,))

    db.ex("INSERT INTO alerts (kind, severity, message, delivered) VALUES ('disk', 'critical', 'Root FS full', 'failed')")
    db.ex("INSERT INTO catalog (name, group_name, priority, needs_change) VALUES ('Prod DB Failover', '', 'high', 0)")
    db.ex("INSERT INTO settings (k, v) VALUES ('smtp_host', '')")

    endpoints = [
        ("/api/v1/compliance/cab-change-approval-playbook-audit", "CHANGE_MISSING_BACKOUT_PLAN"),
        ("/api/v1/compliance/core-compliance-findings-remediation-audit", "COMPLIANCE_CRITICAL_CONTROL_FAIL"),
        ("/api/v1/compliance/it-contract-vendor-budget-renewal-audit", "BUDGET_CATEGORY_EXCEEDED"),
        ("/api/v1/compliance/it-project-task-raci-delivery-audit", "PROJECT_PAST_FINISH_DATE"),
        ("/api/v1/compliance/alert-delivery-service-catalog-config-audit", "ALERT_UNDELIVERED_CRITICAL"),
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
    assert len(data["pillars"]) >= 190
    keys = {p["key"] for p in data["pillars"]}
    for k in (
        "cab_change_approval_playbook",
        "core_compliance_findings_remediation",
        "it_contract_vendor_budget_renewal",
        "it_project_task_raci_delivery",
        "alert_delivery_service_catalog_config",
    ):
        assert k in keys
