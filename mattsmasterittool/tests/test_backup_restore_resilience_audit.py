import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

os.environ.setdefault("ITOPS_POLLER", "0")
os.environ.setdefault("ITOPS_SCANNER", "0")
os.environ.setdefault("ITOPS_RUNNER", "0")
os.environ.setdefault("ITOPS_P4", "0")

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import app.db as adb
from app.main import app as fastapi_app
from app.p4 import backup_verify as p4_bv
from app.p4 import backups as p4_bk


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_backup_resilience.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        with adb.conn() as c:
            c.executescript(p4_bk.SCHEMA)
            c.executescript(p4_bv.SCHEMA)
        yield db_path


def test_clean_empty_backups_scores_100(isolated_db):
    res = p4_bv.audit_backup_restore_resilience()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_tls_off_failed_stale_jobs_broken_restore_and_disabled_schedule(isolated_db):
    old_ts = (datetime.now(timezone.utc) - timedelta(days=45)).strftime("%Y-%m-%dT%H:%M:%SZ")
    src_id = adb.ex(
        "INSERT INTO backup_sources(name, vendor, url, verify_tls, enabled) "
        "VALUES('Primary Vault', 'veeam', 'https://192.0.2.50:9419', 0, 1)"
    )
    adb.ex(
        "INSERT INTO backup_jobs(source_id, ext_id, name, target, status, last_run) "
        "VALUES(?, 'j1', 'DB Nightly', 'db-prod-01', 'failed', ?)",
        (src_id, old_ts),
    )
    adb.ex(
        "INSERT INTO backup_restore_tests(org_id, backup_name, status, integrity_ok, parity_status, audit_chain_status, created_at) "
        "VALUES(1, 'mmit-2026-11-01.tar.gz', 'fail', 0, 'fail', 'broken', ?)",
        (old_ts,),
    )
    adb.ex(
        "INSERT INTO backup_restore_schedules(org_id, enabled, cadence, alert_on_failure) VALUES(1, 0, 'disabled', 0)"
    )

    res = p4_bv.audit_backup_restore_resilience()
    codes = {f["code"] for f in res["findings"]}
    assert "BACKUP_SOURCE_TLS_UNVERIFIED" in codes
    assert "BACKUP_JOB_FAILED" in codes
    assert "BACKUP_JOB_STALE" in codes
    assert "BACKUP_RESTORE_INTEGRITY_FAILED" in codes
    assert "BACKUP_RESTORE_AUDIT_CHAIN_BROKEN" in codes
    assert "BACKUP_RESTORE_TEST_STALE" in codes
    assert "BACKUP_RESTORE_SCHEDULE_DISABLED" in codes
    assert res["summary"]["score"] <= 35


def test_healthy_backup_and_restore_passes_cleanly(isolated_db):
    now_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    src_id = adb.ex(
        "INSERT INTO backup_sources(name, vendor, url, verify_tls, enabled) "
        "VALUES('Immutable S3', 's3', 'https://198.51.100.10:9000', 1, 1)"
    )
    adb.ex(
        "INSERT INTO backup_jobs(source_id, ext_id, name, target, status, last_run) "
        "VALUES(?, 'j2', 'Core DB', 'db-prod-01', 'success', ?)",
        (src_id, now_ts),
    )
    adb.ex(
        "INSERT INTO backup_restore_tests(org_id, backup_name, status, integrity_ok, parity_status, audit_chain_status, created_at) "
        "VALUES(1, 'mmit-latest.tar.gz', 'pass', 1, 'pass', 'ok', ?)",
        (now_ts,),
    )
    adb.ex(
        "INSERT INTO backup_restore_schedules(org_id, enabled, cadence, alert_on_failure) VALUES(1, 1, 'weekly', 1)"
    )
    res = p4_bv.audit_backup_restore_resilience()
    assert res["summary"]["score"] == 100
    assert res["summary"]["findings_total"] == 0


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_bv, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch("app.main.require", return_value=None):
        r_json = client.get("/api/v1/compliance/backup-restore-resilience-audit")
        assert r_json.status_code == 200
        assert r_json.json()["summary"]["score"] == 100

        r_md = client.get("/api/v1/compliance/backup-restore-resilience-audit?format=md")
        assert r_md.status_code == 200
        assert "Backup Resilience, TLS Transport & Restore-Verification Audit" in r_md.text
