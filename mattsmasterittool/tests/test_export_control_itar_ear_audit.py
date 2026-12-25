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
from app.p4 import exportctl as p4_ec


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_ec_audit.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        yield db_path


def test_clean_empty_export_control_scores_100(isolated_db):
    res = p4_ec.audit_export_control_itar_ear()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_missing_tcp_unclassified_open_review_and_csl_hit(isolated_db):
    adb.ex("INSERT INTO ec_items(id, org_id, kind, ref_label, regime, license_ref, tcp_ref) VALUES(1, 1, 'Document', 'radar-spec', 'ITAR', '', '')")
    adb.ex("INSERT INTO ec_items(id, org_id, kind, ref_label, regime) VALUES(2, 1, 'Data set', 'telemetry-dump', 'Unknown')")
    adb.ex("INSERT INTO ec_reviews(id, org_id, item_id, username, reason, status) VALUES(1, 1, 1, 'svc-ops', 'access check', 'Open')")
    adb.ex("INSERT INTO csl_screenings(id, org_id, subject_kind, subject_id, name, ts, by, hit_count, hits) VALUES(1, 1, 'vendor', 1, 'Sample Restricted Co', '2026-12-25T00:00:00Z', 'svc-ops', 2, '[]')")

    res = p4_ec.audit_export_control_itar_ear()
    codes = {f["code"] for f in res["findings"]}
    assert "EC_CONTROLLED_MISSING_TCP_OR_LICENSE" in codes
    assert "EC_ITEM_UNCLASSIFIED_REGIME" in codes
    assert "EC_OPEN_FSO_REVIEWS" in codes
    assert "EC_CSL_SCREENING_HIT" in codes
    assert res["summary"]["score"] == 60


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_ec, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch.object(p4_ec, "require", return_value=None):
        r_json = client.get("/api/v1/compliance/export-control-itar-ear-audit")
        assert r_json.status_code == 200
        assert r_json.json()["summary"]["score"] == 100

        r_md = client.get("/api/v1/compliance/export-control-itar-ear-audit?format=md")
        assert r_md.status_code == 200
        assert "ITAR / EAR Export Control & Consolidated Screening List Audit" in r_md.text
