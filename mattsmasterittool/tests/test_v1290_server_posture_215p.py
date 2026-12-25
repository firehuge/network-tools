"""Tests for 215-Pillar Enterprise Server Posture Milestone (Pillars 211-215)."""
from datetime import date, timedelta
from fastapi.testclient import TestClient


def _boot(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_215p.db"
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


def test_v1290_server_posture_215p_milestone(tmp_path, monkeypatch):
    client, db = _boot(tmp_path, monkeypatch)
    soon = (date.today() + timedelta(days=10)).isoformat()
    past = (date.today() - timedelta(days=5)).isoformat()

    # Pillar 211 + 214
    db.ex(
        "INSERT INTO assets (id, name, site, is_virtual, asset_tag, warranty_end, support_end, renewal_contract_id, public_exposed, exposure_note, snmp_v3, snmp_needs_v3, snmp_login_failed) "
        "VALUES (911, 'dmz-app-01', '', 0, '', ?, ?, NULL, 1, '', 0, 1, 1)",
        (soon, past),
    )

    # Pillar 212
    db.ex("INSERT INTO findings (id, asset_id, title, severity, status, owner, isso_status, bod_due) VALUES (912, 911, 'Open KEV', 'Critical', 'Open', '', '', ?)", (past,))
    db.ex("INSERT INTO controls (id, framework, control_id, title, severity, ansible_hook) VALUES (912, 'NIST-800-53', 'SI-2', 'Flaw Remediation', 'High', '')")

    # Pillar 213
    db.ex("INSERT INTO cloud_accounts (id, provider, name, status, last_sync) VALUES (913, 'aws', 'prod-acct', 'error', '')")
    db.ex("INSERT INTO cloud_costs (id, account_id, day, service, cost) VALUES (913, 9999, ?, 'EC2', 50000.0)", (past,))
    db.ex("INSERT INTO budgets (fy, category, amount) VALUES (2026, 'Cloud', 10000.0)")

    # Pillar 215
    db.ex("INSERT INTO alerts (id, kind, severity, message, resolved_ts, acked_by, repeat_count) VALUES (915, 'disk_full', 'Critical', 'Root volume 99%', '', '', 8)")
    db.ex("INSERT INTO webhook_deliveries (id, hook_id, event, status, code) VALUES (915, 1, 'alert.fired', 'failed', 503)")

    endpoints = [
        ("/api/v1/compliance/server-warranty-support-renewal-hygiene-audit", "PUBLIC_EXPOSED_ASSET_MISSING_JUSTIFICATION"),
        ("/api/v1/compliance/server-compliance-control-evidence-freshness-audit", "CISA_BOD_REMEDIATION_OVERDUE"),
        ("/api/v1/compliance/server-cloud-spend-budget-envelope-audit", "CLOUD_SPEND_EXCEEDS_BUDGET_ENVELOPE"),
        ("/api/v1/compliance/server-snmpv3-exposure-and-inventory-hygiene-audit", "ASSET_SNMPV3_MIGRATION_DEBT"),
        ("/api/v1/compliance/server-alert-storm-and-webhook-delivery-hygiene-audit", "UNRESOLVED_ALERT_STORM_REPEAT"),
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
    assert len(data["pillars"]) >= 215
    keys = {p["key"] for p in data["pillars"]}
    for k in (
        "server_warranty_support_renewal_hygiene",
        "server_compliance_control_evidence_freshness",
        "server_cloud_spend_budget_envelope_audit",
        "server_snmpv3_exposure_and_inventory_hygiene",
        "server_alert_storm_and_webhook_delivery_hygiene",
    ):
        assert k in keys
