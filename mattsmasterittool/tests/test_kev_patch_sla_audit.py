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
from app.p4 import kev_priority as p4_kev


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_kev_sla_audit.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        yield db_path


def test_clean_zero_kev_exposure_scores_100(isolated_db):
    res = p4_kev.audit_kev_patch_sla_compliance()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_overdue_ransomware_due_soon_unpromoted_and_stale_catalog(isolated_db):
    mock_data = {
        "summary": {
            "catalog_entries": 1200,
            "catalog_version": "2026.01.01",
            "catalog_imported_at": "2026-01-01T00:00:00Z",
            "total_matched": 5,
            "overdue_count": 2,
            "due_soon_count": 1,
            "ransomware_count": 1,
            "unpromoted_count": 3,
        }
    }
    with patch.object(p4_kev, "load_org_kev_prioritization", return_value=mock_data):
        res = p4_kev.audit_kev_patch_sla_compliance(org_id=1, max_catalog_age_days=14)
        codes = {f["code"] for f in res["findings"]}
        assert "KEV_BOD2201_OVERDUE" in codes
        assert "KEV_RANSOMWARE_ACTIVE_EXPOSURE" in codes
        assert "KEV_DUE_SOON_WINDOW" in codes
        assert "KEV_UNPROMOTED_POAM_GAP" in codes
        assert "KEV_CATALOG_STALE" in codes
        assert res["summary"]["score"] == 53


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_kev, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch.object(p4_kev, "require", return_value=None):
        r_json = client.get("/api/v1/compliance/kev-patch-sla-audit")
        assert r_json.status_code == 200
        assert r_json.json()["summary"]["score"] == 100

        r_md = client.get("/api/v1/compliance/kev-patch-sla-audit?format=md")
        assert r_md.status_code == 200
        assert "CISA BOD 22-01 KEV Patch-SLA & POA&M Compliance Audit" in r_md.text
