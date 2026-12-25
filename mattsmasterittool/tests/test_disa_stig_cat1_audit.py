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
from app.p4 import stigview as p4_st


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_stig.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        yield db_path


def test_clean_empty_stig_scores_100(isolated_db):
    res = p4_st.audit_disa_stig_cat1_hygiene()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_open_cat1_stale_scan_and_unassigned_asset(isolated_db):
    adb.ex("INSERT INTO assets(id, name, ip, type) VALUES(50, 'app-srv-01', '192.0.2.50', 'server')")
    adb.ex(
        "INSERT INTO findings(id, asset_id, title, severity, status, last_seen) "
        "VALUES(500, 50, 'RHEL 9 STIG V-257777 FIPS mode disabled', 'critical', 'open', '2026-06-01T00:00:00Z')"
    )

    res = p4_st.audit_disa_stig_cat1_hygiene(max_scan_age_days=90)
    codes = {f["code"] for f in res["findings"]}
    assert "STIG_CAT1_OPEN_FINDING" in codes
    assert "STIG_SCAN_STALE" in codes
    assert res["summary"]["score"] <= 75


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_st, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch.object(p4_st, "require", return_value=None):
        r_json = client.get("/api/v1/compliance/disa-stig-cat1-audit")
        assert r_json.status_code == 200
        assert r_json.json()["summary"]["score"] == 100

        r_md = client.get("/api/v1/compliance/disa-stig-cat1-audit?format=md")
        assert r_md.status_code == 200
        assert "DISA STIG CAT I & Checklist Currency Audit" in r_md.text
