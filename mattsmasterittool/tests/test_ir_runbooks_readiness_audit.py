import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone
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
from app.p4 import ir_runbooks as p4_ir


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_ir_readiness.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        with adb.conn() as c:
            c.executescript(p4_ir.SCHEMA)
        yield db_path


def test_clean_empty_ir_scores_100(isolated_db):
    res = p4_ir.audit_ir_runbook_readiness()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_unowned_stale_runbook_dfars_overdue_and_missing_aar(isolated_db):
    old_ts = (datetime.now(timezone.utc) - timedelta(days=400)).strftime("%Y-%m-%dT%H:%M:%SZ")
    past_dl = (datetime.now(timezone.utc) - timedelta(hours=12)).strftime("%Y-%m-%dT%H:%M:%SZ")

    rb_id = adb.ex(
        "INSERT INTO ir_runbooks(org_id, slug, title, owner, created_at, updated_at) "
        "VALUES(1, 'ransomware', 'Ransomware Containment', '', ?, ?)",
        (old_ts, old_ts),
    )
    adb.ex(
        "INSERT INTO ir_exercises(org_id, runbook_id, runbook_title, title, dfars_72h_applicable, started_at, dfars_deadline_at, status, updated_at) "
        "VALUES(1, ?, 'Ransomware Containment', 'Live CUI Incident', 1, ?, ?, 'in_progress', ?)",
        (rb_id, old_ts, past_dl, old_ts),
    )
    adb.ex(
        "INSERT INTO ir_exercises(org_id, runbook_id, runbook_title, title, dfars_72h_applicable, started_at, status, aar_summary, report_sha256, completed_at, updated_at) "
        "VALUES(1, ?, 'Ransomware Containment', 'Old Tabletop', 0, ?, 'completed', '', '', ?, ?)",
        (rb_id, old_ts, old_ts, old_ts),
    )

    res = p4_ir.audit_ir_runbook_readiness()
    codes = {f["code"] for f in res["findings"]}
    assert "IR_RUNBOOK_UNOWNED" in codes
    assert "IR_RUNBOOK_STALE" in codes
    assert "IR_DFARS_72H_OVERDUE" in codes
    assert "IR_EXERCISE_MISSING_AAR_EVIDENCE" in codes
    assert "IR_TABLETOP_DRILL_STALE" in codes
    assert res["summary"]["score"] <= 55


def test_healthy_ir_program_passes_cleanly(isolated_db):
    now_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    rb_id = adb.ex(
        "INSERT INTO ir_runbooks(org_id, slug, title, owner, created_at, updated_at) "
        "VALUES(1, 'phishing', 'Phishing Triage', 'svc-ops', ?, ?)",
        (now_ts, now_ts),
    )
    adb.ex(
        "INSERT INTO ir_exercises(org_id, runbook_id, runbook_title, title, dfars_72h_applicable, started_at, status, aar_summary, report_sha256, completed_at, updated_at) "
        "VALUES(1, ?, 'Phishing Triage', 'Q4 Tabletop', 0, ?, 'completed', 'Contained within 14m.', 'abc123sha256', ?, ?)",
        (rb_id, now_ts, now_ts, now_ts),
    )
    res = p4_ir.audit_ir_runbook_readiness()
    assert res["summary"]["score"] == 100
    assert res["summary"]["findings_total"] == 0


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_ir, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch.object(p4_ir, "require", return_value=None):
        r_json = client.get("/api/v1/compliance/ir-runbook-readiness-audit")
        assert r_json.status_code == 200
        assert r_json.json()["summary"]["score"] == 100

        r_md = client.get("/api/v1/compliance/ir-runbook-readiness-audit?format=md")
        assert r_md.status_code == 200
        assert "Incident Response Runbook, Tabletop Drill & DFARS 72h Readiness Audit" in r_md.text
