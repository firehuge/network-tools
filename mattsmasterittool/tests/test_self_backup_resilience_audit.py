import os
import sys
import tempfile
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
from app.p4 import selfbackup as p4_sb


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_selfbackup_audit.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        yield db_path


def test_clean_default_selfbackup_policy_scores_100(isolated_db):
    res = p4_sb.audit_self_backup_resilience()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_disabled_schedule_low_retention_failure_and_stale_backup(isolated_db):
    adb.ex("INSERT OR REPLACE INTO settings(k, v) VALUES('sb_hours', '0')")
    adb.ex("INSERT OR REPLACE INTO settings(k, v) VALUES('sb_keep', '2')")
    adb.ex(
        "INSERT INTO sb_log(id, ts, kind, name, size, who, ok, note) VALUES(1, '2026-01-01T00:00:00Z', 'auto', 'old.tar.gz', 0, 'svc-ops', 1, 'ok')"
    )
    adb.ex(
        "INSERT INTO sb_log(id, ts, kind, name, size, who, ok, note) VALUES(2, '2026-12-25T00:00:00Z', 'auto', 'fail.tar.gz', 0, 'svc-ops', 0, 'disk full')"
    )

    res = p4_sb.audit_self_backup_resilience(max_interval_hours=48, min_retention_copies=7, max_backup_age_hours=72)
    codes = {f["code"] for f in res["findings"]}
    assert "SELFBACKUP_SCHEDULE_STALE_OR_DISABLED" in codes
    assert "SELFBACKUP_LOW_RETENTION" in codes
    assert "SELFBACKUP_RECENT_FAILURE" in codes
    assert "SELFBACKUP_ZERO_BYTE_ARTIFACT" in codes
    assert "SELFBACKUP_STALE_LAST_SUCCESS" in codes
    assert res["summary"]["score"] == 50


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_sb, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch.object(p4_sb, "require", return_value=None):
        r_json = client.get("/api/v1/compliance/self-backup-resilience-audit")
        assert r_json.status_code == 200
        assert r_json.json()["summary"]["score"] == 100

        r_md = client.get("/api/v1/compliance/self-backup-resilience-audit?format=md")
        assert r_md.status_code == 200
        assert "Platform Self-Backup Schedule, Retention & Integrity Audit" in r_md.text
