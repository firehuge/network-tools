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
from app.p4 import cmmcprog as p4_cm


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_cmmc_audit.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        yield db_path


def test_clean_empty_cmmc_scores_100(isolated_db):
    res = p4_cm.audit_cmmc_sprs_readiness()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_missing_ssp_low_sprs_overdue_poam_and_self_affirmation(isolated_db):
    adb.ex(
        "INSERT INTO cmmc_assessments(id, system_id, name, level, status, assessor, score, has_ssp, closeout_due) "
        "VALUES(1, 1, 'CUI Enclave', 'Level 2', 'Conditional', 'svc-ops', 72, 0, '2026-06-01')"
    )
    adb.ex(
        "INSERT INTO cmmc_affirmations(id, assessment_id, affirming_official, date, next_due, sprs_entry_ref) "
        "VALUES(1, 1, 'svc-ops', '2025-01-01', '2026-01-01', 'SPRS-001')"
    )

    res = p4_cm.audit_cmmc_sprs_readiness(min_conditional_score=88)
    codes = {f["code"] for f in res["findings"]}
    assert "CMMC_MISSING_SSP" in codes
    assert "CMMC_SPRS_BELOW_THRESHOLD" in codes
    assert "CMMC_POAM_CLOSEOUT_OVERDUE" in codes
    assert "CMMC_ASSESSOR_SELF_AFFIRMATION" in codes
    assert "CMMC_ANNUAL_AFFIRMATION_EXPIRED" in codes
    assert res["summary"]["score"] == 40


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_cm, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch.object(p4_cm, "require", return_value=None):
        r_json = client.get("/api/v1/compliance/cmmc-sprs-readiness-audit")
        assert r_json.status_code == 200
        assert r_json.json()["summary"]["score"] == 100

        r_md = client.get("/api/v1/compliance/cmmc-sprs-readiness-audit?format=md")
        assert r_md.status_code == 200
        assert "CMMC 2.0 & SPRS Affirmation Readiness Audit" in r_md.text
