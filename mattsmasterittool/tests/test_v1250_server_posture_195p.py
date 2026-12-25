"""Tests for 195-Pillar Enterprise Server Posture Milestone (Pillars 191-195: Cross-Table Correlations)."""
from datetime import date, timedelta
from fastapi.testclient import TestClient


def _boot(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_195p.db"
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


def test_v1250_server_posture_195p_milestone(tmp_path, monkeypatch):
    client, db = _boot(tmp_path, monkeypatch)
    past = (date.today() - timedelta(days=15)).isoformat()
    soon = (date.today() + timedelta(days=10)).isoformat()

    # Pillar 191 & 192 & 195 fixtures
    db.ex("INSERT INTO assets (id, name, owner_group, eol_date) VALUES (1, 'app-prod-01', '', ?)", (past,))
    db.ex("INSERT INTO cves (cve_id, cvss, severity, kev, kev_due) VALUES ('CVE-2026-9999', 9.8, 'Critical', 1, ?)", (past,))
    db.ex("INSERT INTO asset_cves (asset_id, cve_id, status) VALUES (1, 'CVE-2026-9999', 'Open')")
    db.ex("INSERT INTO certs (id, name, host, not_after, auto_renew) VALUES (1, 'app-prod-tls', 'app-prod-01', ?, 0)", (past,))
    db.ex("INSERT INTO certs (id, name, host, not_after, auto_renew) VALUES (2, 'web-edge-tls', '192.0.2.25', ?, 0)", (soon,))
    db.ex("INSERT INTO controls (id, framework, control_id, title, severity) VALUES (1, 'CIS', 'CIS-5.2', 'Root SSH', 'high')")
    db.ex("INSERT INTO compliance (asset_id, control_pk, status) VALUES (1, 1, 'Fail')")
    db.ex("INSERT INTO findings (asset_id, source, title, severity, status) VALUES (1, 'trivy', 'Kernel LPE', 'critical', 'open')")

    # Pillar 193 fixtures
    db.ex("INSERT INTO changes (id, title, change_type, risk, status, ticket_id) VALUES (1, 'Emergency DB Patch', 'emergency', 'high', 'Approved', NULL)")
    db.ex("INSERT INTO ansible_jobs (change_id, playbook, status) VALUES (1, 'db-patch.yml', 'Failed')")
    db.ex("INSERT INTO alerts (kind, severity, message, delivered) VALUES ('db', 'critical', 'Replication lag', 'failed')")

    # Pillar 194 fixtures
    db.ex("INSERT INTO cloud_accounts (id, provider, name, status) VALUES (1, 'aws', 'prod-aws', 'error')")
    db.ex("INSERT INTO cloud_resources (id, account_id, rid, name, attached, est_monthly) VALUES (1, 1, 'vol-orphan-1', 'orphan-ebs', 0, 5000.0)")
    db.ex("INSERT INTO budgets (fy, category, amount) VALUES (2026, 'Cloud Infrastructure', 40000.0)")

    # Pillar 195 fixtures
    db.ex("INSERT INTO users (id, username, pw_hash, source) VALUES (50, 'svc-admin-empty', '', 'local')")
    db.ex("INSERT INTO audit (id, ts, who, action) VALUES (50, '2026-12-25', '', 'role_change')")

    endpoints = [
        ("/api/v1/compliance/server-blast-radius-unpatched-kev-audit", "KEV_AND_EXPIRED_TLS_COMPOUND_RISK"),
        ("/api/v1/compliance/server-eol-compliance-exposure-audit", "EOL_ASSET_ACTIVE_COMPLIANCE_EXPOSURE"),
        ("/api/v1/compliance/change-incident-correlation-stability-audit", "EMERGENCY_CHANGE_NO_INCIDENT_TICKET"),
        ("/api/v1/compliance/cloud-cost-orphan-contract-governance-audit", "CLOUD_RUN_RATE_EXCEEDS_FY_BUDGET"),
        ("/api/v1/compliance/privileged-access-audit-trail-integrity-audit", "AUDIT_LOG_UNATTRIBUTED_EVENTS"),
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
    assert len(data["pillars"]) >= 195
    keys = {p["key"] for p in data["pillars"]}
    for k in (
        "server_blast_radius_unpatched_kev",
        "server_eol_compliance_exposure",
        "change_incident_correlation_stability",
        "cloud_cost_orphan_contract_governance",
        "privileged_access_audit_trail_integrity",
    ):
        assert k in keys
