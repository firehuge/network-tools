"""Tests for 205-Pillar Enterprise Server Posture Milestone (Pillars 201-205)."""
from datetime import date, timedelta
from fastapi.testclient import TestClient


def _boot(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_205p.db"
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


def test_v1270_server_posture_205p_milestone(tmp_path, monkeypatch):
    client, db = _boot(tmp_path, monkeypatch)
    past = (date.today() - timedelta(days=20)).isoformat()
    future = (date.today() + timedelta(days=30)).isoformat()

    # Pillar 201 + 203 fixtures
    db.ex("INSERT INTO metrics (id, asset_id, ts, source, cpu, mem, disk) VALUES (1, 7, '2026-12-25', 'agent', 88.0, 86.0, 93.0)")
    db.ex("INSERT INTO alerts (kind, severity, message, delivered) VALUES ('backup', 'critical', 'Nightly snapshot failed', 'ok')")
    db.ex("INSERT INTO changes (id, title, backout) VALUES (1, 'SAN Storage Failover Drill', '')")
    db.ex("INSERT INTO contracts (name, vendor, category, cost, renewal_date) VALUES ('SAN Support', 'StorageCo', 'Storage', 12000.0, ?)", (future,))

    # Pillar 202 fixtures
    db.ex("INSERT INTO cves (cve_id, cvss, severity) VALUES ('CVE-2026-3001', 9.1, 'Critical')")
    db.ex("INSERT INTO cves (cve_id, cvss, severity) VALUES ('CVE-2026-3002', 8.2, 'High')")
    db.ex("INSERT INTO asset_cves (asset_id, cve_id, status) VALUES (7, 'CVE-2026-3001', 'Open')")
    db.ex("INSERT INTO asset_cves (asset_id, cve_id, status) VALUES (7, 'CVE-2026-3002', 'Open')")
    db.ex("INSERT INTO ansible_jobs (change_id, playbook, status) VALUES (1, 'patch-fleet.yml', 'Queued')")

    # Pillar 204 fixtures
    db.ex("INSERT INTO audit (id, ts, who, action) VALUES (77, '2026-12-25', '', 'grant_admin_role')")
    db.ex("INSERT INTO tickets (id, title, priority, status, due) VALUES (77, 'Revoke SSH access for contractor', 'high', 'Open', ?)", (past,))

    # Pillar 205 fixtures (zombie EOL server holding IP, entitlement, and valid cert)
    db.ex("INSERT INTO assets (id, name, eol_date) VALUES (7, 'zombie-web-01', ?)", (past,))
    db.ex("INSERT INTO ip_addrs (id, subnet_id, ip, hostname, asset_id, status) VALUES (7, 1, '192.0.2.77', 'zombie-web-01', 7, 'Allocated')")
    db.ex("INSERT INTO entitlements (id, vendor_id, asset_id, serial, contract_id, level, expires) VALUES (7, 1, 7, 'SN-77', 'C-77', 'Gold', ?)", (future,))
    db.ex("INSERT INTO certs (id, name, host, not_after, auto_renew) VALUES (7, 'zombie-tls', 'zombie-web-01', ?, 1)", (future,))

    endpoints = [
        ("/api/v1/compliance/server-backup-dr-rto-rpo-readiness-audit", "BACKUP_SNAPSHOT_DISK_PRESSURE"),
        ("/api/v1/compliance/server-patch-window-maintenance-hygiene-audit", "MULTI_CVE_ASSET_NO_PATCH_WINDOW"),
        ("/api/v1/compliance/server-capacity-budget-forecast-drift-audit", "SERVER_DUAL_CPU_RAM_PRESSURE"),
        ("/api/v1/compliance/server-identity-rbac-session-audit", "PRIVILEGED_AUDIT_EVENT_UNATTRIBUTED"),
        ("/api/v1/compliance/server-fleet-lifecycle-decommission-hygiene-audit", "EOL_ZOMBIE_SERVER_HOLDS_ALLOCATED_IP"),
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
    assert len(data["pillars"]) == 205
    keys = {p["key"] for p in data["pillars"]}
    for k in (
        "server_backup_dr_rto_rpo_readiness",
        "server_patch_window_maintenance_hygiene",
        "server_capacity_budget_forecast_drift",
        "server_identity_rbac_session_audit",
        "server_fleet_lifecycle_decommission_hygiene",
    ):
        assert k in keys
