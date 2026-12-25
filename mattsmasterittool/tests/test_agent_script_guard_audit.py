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
from app.p4 import agent_scripts as p4_as


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_as_guard.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        yield db_path


def test_clean_empty_agent_scripts_scores_100(isolated_db):
    res = p4_as.audit_agent_script_guard()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_sha256_tamper_custom_exec_timeout_and_sod_self_approval(isolated_db):
    adb.ex(
        "INSERT INTO agent_scripts(id, org_id, slug, name, platform, body, sha256, created_ts, updated_ts) "
        "VALUES(999, 1, 'disk-check-tamper', 'Disk Check', 'linux', 'df -h', '0000deadbeef', '2026-12-25T00:00:00Z', '2026-12-25T00:00:00Z')"
    )
    adb.ex(
        "INSERT INTO agent_script_hosts(id, org_id, asset_id, enabled, allow_custom, max_timeout_sec, updated_ts) "
        "VALUES(1, 1, 10, 1, 1, 1200, '2026-12-25T00:00:00Z')"
    )
    adb.ex(
        "INSERT INTO agent_script_jobs(id, org_id, asset_id, script_id, script_slug, script_name, platform, risk_tier, script_sha256, script_body, reason, status, requested_by, requested_ts, approved_by) "
        "VALUES(999, 1, 10, 999, 'disk-check-tamper', 'Disk Check', 'linux', 'mutating', '0000', 'df -h', 'maint', 'completed', 'svc-ops', '2026-12-25T00:00:00Z', 'svc-ops')"
    )

    res = p4_as.audit_agent_script_guard(max_timeout_limit=600)
    codes = {f["code"] for f in res["findings"]}
    assert "AGENT_SCRIPT_SHA256_MISMATCH" in codes
    assert "AGENT_SCRIPT_CUSTOM_EXEC_ENABLED" in codes
    assert "AGENT_SCRIPT_EXCESSIVE_TIMEOUT" in codes
    assert "AGENT_SCRIPT_SOD_SELF_APPROVAL" in codes
    assert res["summary"]["score"] == 55


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_as, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch("app.main.require", return_value=None):
        r_json = client.get("/api/v1/compliance/agent-script-guard-audit")
        assert r_json.status_code == 200
        assert r_json.json()["summary"]["score"] == 100

        r_md = client.get("/api/v1/compliance/agent-script-guard-audit?format=md")
        assert r_md.status_code == 200
        assert "Signed Remote Agent Script Execution & SoD Guardrail Audit" in r_md.text
