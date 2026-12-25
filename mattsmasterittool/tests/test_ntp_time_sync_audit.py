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
from app.p4 import ntp as p4_ntp


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_ntp_audit.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        yield db_path


def test_clean_default_ntp_redundancy_scores_100(isolated_db):
    with patch.object(p4_ntp, "chrony_status", return_value={"ok": True, "state": "synced", "sources": []}):
        res = p4_ntp.audit_ntp_time_sync()
        assert res["summary"]["score"] == 100
        assert res["summary"]["grade"] == "A"
        assert res["summary"]["configured_servers"] == 2
        assert res["summary"]["findings_total"] == 0


def test_detects_missing_backup_and_unsynced_chrony(isolated_db):
    adb.ex("INSERT OR REPLACE INTO settings(k, v) VALUES('ntp_backup', '')")
    with patch.object(p4_ntp, "chrony_status", return_value={"ok": False, "state": "unsynchronised", "sources": []}):
        res = p4_ntp.audit_ntp_time_sync(min_ntp_servers=2)
        codes = {f["code"] for f in res["findings"]}
        assert "NTP_INSUFFICIENT_REDUNDANCY" in codes
        assert "NTP_NO_BACKUP_SERVER" in codes
        assert "NTP_CHRONY_UNSYNCED" in codes
        assert res["summary"]["score"] == 80


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_ntp, "chrony_status", return_value={"ok": True, "state": "synced", "sources": []}), \
         patch.object(p4_ntp, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch.object(p4_ntp, "require", return_value=None):
        r_json = client.get("/api/v1/compliance/ntp-time-sync-audit")
        assert r_json.status_code == 200
        assert r_json.json()["summary"]["score"] == 100

        r_md = client.get("/api/v1/compliance/ntp-time-sync-audit?format=md")
        assert r_md.status_code == 200
        assert "Server NTP Time-Sync Redundancy & Chrony Integrity Audit" in r_md.text
