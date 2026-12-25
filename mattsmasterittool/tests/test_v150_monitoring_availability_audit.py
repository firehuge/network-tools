import os
import shutil
import sqlite3
import tempfile
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def isolated_env(monkeypatch):
    td = tempfile.mkdtemp(prefix="mmit_v150_mon_")
    db_path = os.path.join(td, "itops.db")
    monkeypatch.setenv("ITOPS_DB", db_path)
    monkeypatch.setenv("DATA_DIR", td)
    monkeypatch.setenv("ITOPS_POLLER", "0")
    monkeypatch.setenv("ITOPS_SCANNER", "0")
    monkeypatch.setenv("ITOPS_RUNNER", "0")
    monkeypatch.setenv("ITOPS_P4", "0")

    import app.db as db_mod
    from app.p4 import backups, grc, monv2, selfbackup, svcmon

    monkeypatch.setattr(db_mod, "DB_PATH", db_path)
    monkeypatch.setattr(db_mod, "DATA_DIR", td)
    db_mod.init()
    with sqlite3.connect(db_path) as con:
        con.executescript(svcmon.SCHEMA)
        con.executescript(monv2.SCHEMA)
        con.executescript(backups.SCHEMA)
        con.executescript(selfbackup.SCHEMA)
        con.execute("DELETE FROM mon_thresholds")
        con.commit()
    try:
        yield db_path, grc
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_monitoring_availability_empty_clean(isolated_env):
    _db_path, grc = isolated_env
    res = grc.audit_monitoring_availability()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0
    md = grc._monitoring_availability_markdown(res)
    assert "Enterprise Monitoring, Service Availability & Backup Resilience Audit" in md
    assert "CLEAN" in md


def test_monitoring_availability_healthy_ops(isolated_env):
    db_path, grc = isolated_env
    now = datetime.now(timezone.utc)
    now_iso = now.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    end_iso = (now + timedelta(hours=2)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    with sqlite3.connect(db_path) as con:
        con.execute("INSERT INTO asset_watch_services(asset_id, names) VALUES (10, 'CertSvc,WinRM')")
        con.execute("INSERT INTO asset_services(asset_id, name, status, last_seen) VALUES (10, 'CertSvc', 'running', ?)", (now_iso,))
        con.execute("INSERT INTO asset_services(asset_id, name, status, last_seen) VALUES (10, 'WinRM', 'active', ?)", (now_iso,))
        con.execute("INSERT INTO mon_thresholds(id, metric, warn, crit, enabled) VALUES (1, 'cpu', 80, 95, 1)")
        con.execute("INSERT INTO notify_routes(id, name, target_type, target, enabled) VALUES (1, 'SOC', 'webhook', 'https://example.invalid/hook', 1)")
        con.execute("INSERT INTO notify_route_log(id, ts, route_id, kind, result) VALUES (1, ?, 1, 'alert', '200 ok')", (now_iso,))
        con.execute("INSERT INTO maint_windows(id, name, start, end, enabled) VALUES (1, 'Patching', ?, ?, 1)", (now_iso, end_iso))
        con.execute("INSERT INTO backup_sources(id, name, vendor, url, verify_tls, enabled) VALUES (1, 'Veeam-01', 'veeam', 'https://198.51.100.50:9419', 1, 1)")
        con.execute(
            "INSERT INTO backup_jobs(id, source_id, ext_id, name, target, status, last_run, last_success, rpo_hours) VALUES (1, 1, 'j1', 'Daily-DB', 'db-01', 'success', ?, ?, 26)",
            (now_iso, now_iso),
        )
        con.execute("INSERT INTO sb_log(id, ts, kind, name, size, who, ok, note) VALUES (1, ?, 'auto', 'mmit-nightly.tar.gz', 1024, 'system', 1, 'ok')", (now_iso,))
        con.commit()

    res = grc.audit_monitoring_availability()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_monitoring_availability_detects_all_violations(isolated_env):
    db_path, grc = isolated_env
    now = datetime.now(timezone.utc)
    now_iso = now.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    stale_iso = (now - timedelta(hours=80)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    long_end_iso = (now + timedelta(hours=120)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    with sqlite3.connect(db_path) as con:
        con.execute("INSERT INTO asset_watch_services(asset_id, names) VALUES (20, 'CertSvc,MissingSvc')")
        con.execute("INSERT INTO asset_services(asset_id, name, status, last_seen) VALUES (20, 'CertSvc', 'stopped', ?)", (now_iso,))
        con.execute("INSERT INTO mon_thresholds(id, metric, warn, crit, enabled) VALUES (1, 'disk', 80, 95, 1)")
        con.execute("INSERT INTO notify_route_log(id, ts, route_id, kind, result) VALUES (1, ?, 1, 'alert', '500 timeout')", (now_iso,))
        con.execute("INSERT INTO maint_windows(id, name, start, end, enabled) VALUES (1, 'Endless-Maint', ?, ?, 1)", (now_iso, long_end_iso))
        for i in range(1, 27):
            con.execute("INSERT INTO alert_suppressions(id, ts, asset_id, kind, severity) VALUES (?, ?, 20, 'cpu', 'high')", (i, now_iso))
        con.execute("INSERT INTO backup_sources(id, name, vendor, url, verify_tls, enabled, last_error) VALUES (1, 'Rubrik-Lab', 'rubrik', 'https://198.51.100.60', 0, 1, 'auth failed')")
        con.execute(
            "INSERT INTO backup_jobs(id, source_id, ext_id, name, target, status, last_run, last_success, rpo_hours) VALUES (1, 1, 'j2', 'Nightly-Core', 'core-01', 'failed', ?, ?, 24)",
            (now_iso, stale_iso),
        )
        con.execute("INSERT INTO sb_log(id, ts, kind, name, size, who, ok, note) VALUES (1, ?, 'auto', 'mmit-old.tar.gz', 0, 'system', 0, 'disk full')", (stale_iso,))
        con.commit()

    res = grc.audit_monitoring_availability(max_maint_hours=72, max_self_backup_age_hours=48)
    codes = {f["code"] for f in res["findings"]}
    expected = {
        "WATCHED_SERVICE_DOWN",
        "WATCHED_SERVICE_MISSING",
        "NOTIFY_ROUTES_MISSING",
        "NOTIFY_DELIVERY_FAILED",
        "MAINT_WINDOW_EXCESSIVE",
        "EXCESSIVE_ALERT_SUPPRESSIONS",
        "BACKUP_SOURCE_TLS_UNVERIFIED",
        "BACKUP_SOURCE_POLL_ERROR",
        "BACKUP_JOB_FAILED",
        "BACKUP_RPO_BREACHED",
        "SELF_BACKUP_FAILED",
        "SELF_BACKUP_STALE",
    }
    assert expected.issubset(codes), f"Missing codes: {expected - codes}"
    assert res["summary"]["score"] < 30


def test_monitoring_availability_http_endpoint(isolated_env, monkeypatch):
    _db_path, grc = isolated_env
    from fastapi import FastAPI

    app = FastAPI()
    app.include_router(grc.router)
    monkeypatch.setattr(grc, "user", lambda req: {"id": 1, "username": "auditor", "is_admin": True})
    monkeypatch.setattr(grc, "require", lambda u, *g: u)
    client = TestClient(app)

    r_json = client.get("/api/v1/compliance/monitoring-availability-audit")
    assert r_json.status_code == 200
    assert r_json.json()["summary"]["score"] == 100

    r_md = client.get("/api/v1/compliance/monitoring-availability-audit?format=md")
    assert r_md.status_code == 200
    assert "text/markdown" in r_md.headers["content-type"]
    assert "# Enterprise Monitoring, Service Availability & Backup Resilience Audit" in r_md.text
