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
from app.p4 import conmon as p4_cm


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_conmon.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        yield db_path


def test_clean_empty_conmon_scores_100(isolated_db):
    res = p4_cm.audit_fedramp_conmon_cadence()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_dr_self_approval_overdue_dr_and_sla_exceeding_fedramp(isolated_db):
    adb.ex(
        "INSERT INTO conmon_dr(id, system_id, dr_type, status, requested_by, ts, decided_by) "
        "VALUES(1, 1, 'Risk Adjustment', 'Approved', 'svc-ops', '2026-10-01T00:00:00Z', 'svc-ops')"
    )
    adb.ex(
        "INSERT INTO conmon_dr(id, system_id, dr_type, status, requested_by, ts, decided_by) "
        "VALUES(2, 1, 'False Positive', 'Pending', 'svc-ops', '2026-09-01T00:00:00Z', '')"
    )
    adb.ex(
        "INSERT INTO conmon_sla_policies(org_id, critical_days, high_days, medium_days) "
        "VALUES(1, 45, 60, 120)"
    )

    res = p4_cm.audit_fedramp_conmon_cadence(max_dr_pending_days=30)
    codes = {f["code"] for f in res["findings"]}
    assert "CONMON_DR_SOD_SELF_APPROVAL" in codes
    assert "CONMON_DR_PENDING_OVERDUE" in codes
    assert "CONMON_SLA_POLICY_EXCEEDS_FEDRAMP" in codes
    assert res["summary"]["score"] == 65


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_cm, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch.object(p4_cm, "require", return_value=None):
        r_json = client.get("/api/v1/compliance/fedramp-conmon-cadence-audit")
        assert r_json.status_code == 200
        assert r_json.json()["summary"]["score"] == 100

        r_md = client.get("/api/v1/compliance/fedramp-conmon-cadence-audit?format=md")
        assert r_md.status_code == 200
        assert "FedRAMP Continuous Monitoring (ConMon) Cadence & DR SoD Audit" in r_md.text
