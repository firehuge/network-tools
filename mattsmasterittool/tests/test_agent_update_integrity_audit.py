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
from app.p4 import agentupdate as p4_au


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_agent_update_audit.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        yield db_path


def test_clean_empty_fleet_scores_100(isolated_db):
    res = p4_au.audit_agent_update_integrity()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_legacy_agent_skew_and_failed_job(isolated_db):
    adb.ex(
        "INSERT INTO agents(id, asset_id, hostname, platform, version, key_hash, revoked) VALUES(1, 10, 'srv-legacy', 'ubuntu', '2.1.0', 'hash-legacy', 0)"
    )
    adb.ex(
        "INSERT INTO agents(id, asset_id, hostname, platform, version, key_hash, revoked) VALUES(2, 11, 'srv-skew', 'ubuntu', '2.4.1', 'hash-skew', 0)"
    )
    adb.ex(
        "INSERT INTO patch_jobs(id, asset_id, kind, status) VALUES(7, 11, 'agent_update', 'failed')"
    )
    with patch.object(p4_au.ag, "script_for", return_value=("mmit_agent.py", b"VERSION='9.9.9'", "abc")), \
         patch.object(p4_au.ag, "script_version", return_value="9.9.9"):
        res = p4_au.audit_agent_update_integrity(min_self_update_version="2.4.0")
        codes = {f["code"] for f in res["findings"]}
        assert "AGENT_LEGACY_NO_SELF_UPDATE" in codes
        assert "AGENT_VERSION_SKEW" in codes
        assert "AGENT_UPDATE_JOB_FAILED" in codes
        assert res["summary"]["score"] == 75


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_au, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch.object(p4_au, "require", return_value=None):
        r_json = client.get("/api/v1/compliance/agent-update-integrity-audit")
        assert r_json.status_code == 200
        assert r_json.json()["summary"]["score"] == 100

        r_md = client.get("/api/v1/compliance/agent-update-integrity-audit?format=md")
        assert r_md.status_code == 200
        assert "Endpoint Agent Auto-Update Signing & Fleet Version Skew Audit" in r_md.text
