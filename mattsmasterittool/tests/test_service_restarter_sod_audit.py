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
from app.p4 import service_restarter as p4_sr


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_sr_sod.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        yield db_path


def test_clean_empty_service_restarter_scores_100(isolated_db):
    res = p4_sr.audit_service_restarter_sod()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_critical_allowlist_self_approval_missing_ticket_and_failed_job(isolated_db):
    adb.ex(
        "INSERT INTO service_restart_allowlist(id, org_id, asset_id, service_name, platform, allow_critical, added_ts) "
        "VALUES(1, 1, 10, 'sshd.service', 'linux', 1, '2026-12-25T00:00:00Z')"
    )
    adb.ex(
        "INSERT INTO service_restart_jobs(id, org_id, asset_id, service_name, platform, reason, ticket_ref, status, requested_by, requested_ts, approved_by) "
        "VALUES(1, 1, 10, 'nginx', 'linux', 'reload', '', 'completed', 'svc-ops', '2026-12-25T00:00:00Z', 'svc-ops')"
    )
    adb.ex(
        "INSERT INTO service_restart_jobs(id, org_id, asset_id, service_name, platform, reason, ticket_ref, status, requested_by, requested_ts, approved_by) "
        "VALUES(2, 1, 10, 'redis', 'linux', 'hang', 'CHG-100', 'failed', 'svc-ops', '2026-12-25T00:00:00Z', 'svc-approver')"
    )

    res = p4_sr.audit_service_restarter_sod()
    codes = {f["code"] for f in res["findings"]}
    assert "SR_CRITICAL_SERVICE_ALLOWLISTED" in codes
    assert "SR_SOD_SELF_APPROVAL" in codes
    assert "SR_MISSING_CHANGE_TICKET" in codes
    assert "SR_FAILED_RESTART_JOBS" in codes
    assert res["summary"]["score"] == 65


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_sr, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch("app.main.require", return_value=None):
        r_json = client.get("/api/v1/compliance/service-restarter-sod-audit")
        assert r_json.status_code == 200
        assert r_json.json()["summary"]["score"] == 100

        r_md = client.get("/api/v1/compliance/service-restarter-sod-audit?format=md")
        assert r_md.status_code == 200
        assert "Service Restarter Separation-of-Duties & Critical-Service Hygiene Audit" in r_md.text
