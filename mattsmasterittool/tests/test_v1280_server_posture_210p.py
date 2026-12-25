"""Tests for 210-Pillar Enterprise Server Posture Milestone (Pillars 206-210)."""
from datetime import date, timedelta
from fastapi.testclient import TestClient


def _boot(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_210p.db"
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


def test_v1280_server_posture_210p_milestone(tmp_path, monkeypatch):
    client, db = _boot(tmp_path, monkeypatch)
    soon = (date.today() + timedelta(days=5)).isoformat()

    # Pillar 206
    db.ex("INSERT INTO assets (id, name, snmp_community) VALUES (1, 'edge-srv-01', 'public')")

    # Pillar 207
    db.ex("INSERT INTO ansible_jobs (id, change_id, playbook, status, check_mode, output) VALUES (1, NULL, 'prod-sysctl.yml', 'Failed', 0, '')")

    # Pillar 208
    db.ex("INSERT INTO vendors (id, name, phone, email) VALUES (901, 'CarrierX', '', '')")
    db.ex("INSERT INTO circuits (id, carrier, circuit_id, status) VALUES (1, 'CarrierX', 'CKT-DOWN-1', 'down')")
    db.ex("INSERT INTO vendor_cases (id, vendor_id, circuit_id, status) VALUES (901, 901, NULL, 'Open')")

    # Pillar 209
    db.ex("INSERT INTO tasks (id, project_id, name, pct, est_hours) VALUES (1, 1, 'Cluster Upgrade', 60, 10.0)")
    db.ex("INSERT INTO time_entries (id, task_id, who, hours) VALUES (1, 1, 'svc-ops', 15.0)")
    db.ex("INSERT INTO time_entries (id, task_id, who, hours) VALUES (2, 1, '', 0.0)")

    # Pillar 210
    db.ex("INSERT INTO certs (id, name, host, key_type, key_size, sig_alg, not_after, auto_renew, deploy_hook) VALUES (1, 'legacy-cert', '192.0.2.99', 'RSA', 1024, 'sha1WithRSAEncryption', ?, 1, '')", (soon,))

    endpoints = [
        ("/api/v1/compliance/server-snmp-monitoring-telemetry-coverage-audit", "ASSET_DEFAULT_SNMP_COMMUNITY"),
        ("/api/v1/compliance/server-ansible-automation-drift-hygiene-audit", "ANSIBLE_LIVE_RUN_WITHOUT_CHANGE_ID"),
        ("/api/v1/compliance/server-vendor-sla-rma-escalation-audit", "DOWN_CIRCUIT_NO_VENDOR_CASE"),
        ("/api/v1/compliance/server-timekeeping-project-effort-integrity-audit", "TASK_EFFORT_BURN_OVERRUN"),
        ("/api/v1/compliance/server-pki-key-crypto-hygiene-synthesis-audit", "ACME_AUTO_RENEW_MISSING_DEPLOY_HOOK"),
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
    assert len(data["pillars"]) >= 210
    keys = {p["key"] for p in data["pillars"]}
    for k in (
        "server_snmp_monitoring_telemetry_coverage",
        "server_ansible_automation_drift_hygiene",
        "server_vendor_sla_rma_escalation_audit",
        "server_timekeeping_project_effort_integrity",
        "server_pki_key_crypto_hygiene_synthesis",
    ):
        assert k in keys
