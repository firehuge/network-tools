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
from app.p4 import dfars as p4_df


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_dfars_audit.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        yield db_path


def test_clean_empty_dfars_scores_100(isolated_db):
    res = p4_df.audit_dfars_cui_reporting()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_overdue_dibnet_missing_forensics_malware_and_unverified_cui_vendor(isolated_db):
    adb.ex(
        "INSERT INTO dfars_incidents(id, org_id, title, discovered_ts, report_due_ts, dibnet_report_no, reported_ts, image_preserved_until, malware_submitted_ts, malware_na, cui_involved, status) "
        "VALUES(1, 1, 'CUI Portal Anomaly', '2026-12-01T00:00:00Z', '2026-12-04T00:00:00Z', '', '', '', '', 0, 1, 'Open')"
    )
    adb.ex(
        "INSERT INTO vendors(name, holds_cui, fedramp_level, fedramp_equiv_ref) "
        "VALUES('Unverified Cloud Host', 1, 'Low', '')"
    )

    res = p4_df.audit_dfars_cui_reporting()
    codes = {f["code"] for f in res["findings"]}
    assert "DFARS_72H_DIBNET_OVERDUE" in codes
    assert "DFARS_FORENSIC_PRESERVATION_MISSING" in codes
    assert "DFARS_MALWARE_SUBMISSION_PENDING" in codes
    assert "DFARS_CUI_VENDOR_UNVERIFIED_FEDRAMP" in codes
    assert res["summary"]["score"] == 55


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_df, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch.object(p4_df, "require", return_value=None):
        r_json = client.get("/api/v1/compliance/dfars-cui-reporting-audit")
        assert r_json.status_code == 200
        assert r_json.json()["summary"]["score"] == 100

        r_md = client.get("/api/v1/compliance/dfars-cui-reporting-audit?format=md")
        assert r_md.status_code == 200
        assert "DFARS 252.204-7012 CUI Cyber Incident Reporting & FedRAMP Equivalency Audit" in r_md.text
