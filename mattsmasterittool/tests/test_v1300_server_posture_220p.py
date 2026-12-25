"""Tests for 220-Pillar Milestone 13.0.0-beta.1 Enterprise Server Posture (Pillars 216-220)."""
from datetime import date, timedelta
from fastapi.testclient import TestClient


def _boot(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_220p.db"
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


def test_v1300_server_posture_220p_milestone(tmp_path, monkeypatch):
    client, db = _boot(tmp_path, monkeypatch)
    soon = (date.today() + timedelta(days=15)).isoformat()
    past = (date.today() - timedelta(days=3)).isoformat()

    # Pillar 216
    db.ex("INSERT INTO tickets (id, title, priority, status, assignee, due, major, incident_commander, response_due, responded_ts) VALUES (916, 'Core DB Outage', 'Critical', 'Open', '', ?, 1, '', ?, '')", (past, past))

    # Pillar 217
    db.ex("INSERT INTO changes (id, title, change_type, risk, status, backout, test_plan, approved_ts, pir_status, retro) VALUES (917, 'Emergency Kernel Patch', 'Emergency', 'High', 'Implemented', '', '', '', 'Pending', 1)")

    # Pillar 218
    db.ex("INSERT INTO contracts (id, name, vendor, cost, renewal_date, owner, tbm_tower) VALUES (918, 'Enterprise Support', 'VendorOne', 45000.0, ?, '', '')", (soon,))

    # Pillar 219
    db.ex("INSERT INTO entitlements (id, vendor_id, asset_id, serial, contract_id, level, expires) VALUES (919, 1, 99999, 'SN-919', 99999, '24x7', ?)", (soon,))

    # Pillar 220
    db.ex("INSERT INTO cves (cve_id, summary, cvss, severity, kev, kev_due) VALUES ('CVE-2026-9999', 'Critical RCE', 9.8, 'Critical', 1, ?)", (past,))
    db.ex("INSERT INTO assets (id, name) VALUES (920, 'core-app-220')")
    db.ex("INSERT INTO findings (id, asset_id, title, severity, status) VALUES (920, 920, 'Open RCE', 'Critical', 'Open')")
    db.ex("INSERT INTO alerts (id, asset_id, kind, severity, message, resolved_ts) VALUES (920, 920, 'cpu_high', 'High', 'CPU 99%', '')")

    endpoints = [
        ("/api/v1/compliance/server-ticket-sla-response-and-major-incident-audit", "MAJOR_INCIDENT_MISSING_COMMANDER"),
        ("/api/v1/compliance/server-change-cab-backout-and-pir-audit", "HIGH_RISK_CHANGE_MISSING_BACKOUT_OR_TEST_PLAN"),
        ("/api/v1/compliance/server-contract-renewal-owner-and-tbm-audit", "IMMINENT_CONTRACT_RENEWAL_NO_OWNER"),
        ("/api/v1/compliance/server-entitlement-expiry-and-orphan-audit", "ENTITLEMENT_EXPIRED_OR_30D_EXPIRY"),
        ("/api/v1/compliance/executive-220p-server-milestone-13-synthesis-audit", "MILESTONE13_MULTI_SIGNAL_HOST_CONVERGENCE"),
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
    assert len(data["pillars"]) >= 220
    keys = {p["key"] for p in data["pillars"]}
    for k in (
        "server_ticket_sla_response_and_major_incident_audit",
        "server_change_cab_backout_and_pir_audit",
        "server_contract_renewal_owner_and_tbm_audit",
        "server_entitlement_expiry_and_orphan_audit",
        "executive_220p_server_milestone_13_synthesis",
    ):
        assert k in keys
