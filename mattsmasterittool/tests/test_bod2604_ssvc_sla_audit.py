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
from app.p4 import bod2604 as p4_b4


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_b2604.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        yield db_path


def test_clean_empty_bod2604_scores_100(isolated_db):
    res = p4_b4.audit_bod2604_ssvc_sla()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_repeated_due_date_pushbacks(isolated_db):
    adb.ex(
        "INSERT INTO vuln_due_hist(id, ts, kind, item_id, asset_id, cve_id, old_rule, old_due, new_rule, new_due) "
        "VALUES(1, '2026-10-01T00:00:00Z', 'vuln', 'V-100', 10, 'CVE-2026-1111', 'SSVC-Act', '2026-10-15', 'SSVC-Act', '2026-11-15')"
    )
    adb.ex(
        "INSERT INTO vuln_due_hist(id, ts, kind, item_id, asset_id, cve_id, old_rule, old_due, new_rule, new_due) "
        "VALUES(2, '2026-11-01T00:00:00Z', 'vuln', 'V-100', 10, 'CVE-2026-1111', 'SSVC-Act', '2026-11-15', 'SSVC-Act', '2026-12-30')"
    )

    res = p4_b4.audit_bod2604_ssvc_sla(max_due_pushbacks=2)
    codes = {f["code"] for f in res["findings"]}
    assert "BOD2604_REPEATED_DUE_EXTENSION" in codes
    assert res["summary"]["score"] == 90


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_b4, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch.object(p4_b4, "require", return_value=None):
        r_json = client.get("/api/v1/compliance/bod2604-ssvc-sla-audit")
        assert r_json.status_code == 200
        assert r_json.json()["summary"]["score"] == 100

        r_md = client.get("/api/v1/compliance/bod2604-ssvc-sla-audit?format=md")
        assert r_md.status_code == 200
        assert "CISA BOD 26-04 & SSVC Vulnerability Remediation SLA Audit" in r_md.text
