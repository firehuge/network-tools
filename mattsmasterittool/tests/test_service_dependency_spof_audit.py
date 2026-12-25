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
from app.p4 import servicedep as p4_sdep


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_svcdep_spof.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        yield db_path


def test_clean_empty_dependencies_scores_100(isolated_db):
    res = p4_sdep.audit_service_dependency_spof()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_spof_fanin_cycle_and_unbacked_critical_target(isolated_db):
    adb.ex(
        "INSERT INTO service_dependencies(org_id, source_type, source_id, target_type, target_id, rel_type, criticality, notes) "
        "VALUES(1, 'service', 1, 'asset', 99, 'depends_on', 'Critical', '')"
    )
    adb.ex(
        "INSERT INTO service_dependencies(org_id, source_type, source_id, target_type, target_id, rel_type, criticality, notes) "
        "VALUES(1, 'service', 2, 'asset', 99, 'depends_on', 'High', 'failover ok')"
    )
    adb.ex(
        "INSERT INTO service_dependencies(org_id, source_type, source_id, target_type, target_id, rel_type, criticality, notes) "
        "VALUES(1, 'service', 3, 'asset', 99, 'hosts', 'High', 'failover ok')"
    )
    adb.ex(
        "INSERT INTO service_dependencies(org_id, source_type, source_id, target_type, target_id, rel_type, criticality, notes) "
        "VALUES(1, 'asset', 99, 'service', 1, 'authenticates', 'High', 'loop')"
    )

    res = p4_sdep.audit_service_dependency_spof(spof_fanin_threshold=3)
    codes = {f["code"] for f in res["findings"]}
    assert "SVCDEP_CRITICAL_SPOF_FANIN" in codes
    assert "SVCDEP_CIRCULAR_DEPENDENCY" in codes
    assert "SVCDEP_CRITICAL_NO_BACKUP_EDGE" in codes
    assert "SVCDEP_CRITICAL_UNDOCUMENTED" in codes
    assert res["summary"]["score"] == 68


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_sdep, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch.object(p4_sdep, "require", return_value=None):
        r_json = client.get("/api/v1/compliance/service-dependency-spof-audit")
        assert r_json.status_code == 200
        assert r_json.json()["summary"]["score"] == 100

        r_md = client.get("/api/v1/compliance/service-dependency-spof-audit?format=md")
        assert r_md.status_code == 200
        assert "Service Dependency SPOF, Blast-Radius & Cycle Resilience Audit" in r_md.text
