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
from app.p4 import bod2602 as p4_b2


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_b2602.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        yield db_path


def test_clean_empty_bod2602_scores_100(isolated_db):
    res = p4_b2.audit_bod2602_edge_eos()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_overdue_plan_unreported_and_active_eos_edge_asset(isolated_db):
    adb.ex(
        "INSERT INTO bod2602_list(id, vendor, product, version, eos_date) "
        "VALUES(1, 'EdgeVendor', 'LegacyEdge-500', '9.1', '2025-12-31')"
    )
    adb.ex(
        "INSERT INTO bod2602_plan(asset_id, status, plan_date, done_date, reported_ts) "
        "VALUES(99, 'Planned', '2026-06-01', '', '')"
    )
    adb.ex(
        "INSERT INTO assets(name, ip, vendor, model, type) "
        "VALUES('edge-fw-old', '192.0.2.88', 'EdgeVendor', 'LegacyEdge-500', 'firewall')"
    )

    res = p4_b2.audit_bod2602_edge_eos()
    codes = {f["code"] for f in res["findings"]}
    assert "BOD2602_DECOMMISSION_OVERDUE" in codes
    assert "BOD2602_UNREPORTED_PLAN" in codes
    assert "BOD2602_EOS_EDGE_DEVICE_ACTIVE" in codes
    assert res["summary"]["score"] == 60


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_b2, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch.object(p4_b2, "require", return_value=None):
        r_json = client.get("/api/v1/compliance/bod2602-edge-eos-audit")
        assert r_json.status_code == 200
        assert r_json.json()["summary"]["score"] == 100

        r_md = client.get("/api/v1/compliance/bod2602-edge-eos-audit?format=md")
        assert r_md.status_code == 200
        assert "CISA BOD 26-02 End-of-Support Edge Device Compliance Audit" in r_md.text
