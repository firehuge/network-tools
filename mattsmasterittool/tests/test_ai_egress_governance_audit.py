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
from app.main_p2 import setset
from app.p4 import aiprov as p4_ai, grc as p4_grc


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_ai_gov.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        yield db_path


def test_clean_disabled_ai_scores_100(isolated_db):
    res = p4_ai.audit_ai_egress_governance()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_insecure_ai_egress_quota_retention_and_agreement(isolated_db):
    setset("ai_enabled", "on")
    setset("ai_egress", "public")
    setset("ai_base_url", "http://llm.example.invalid/v1")
    setset("ai_allow_hosts", "")
    setset("ai_golden_min_agreement", "0.50")
    setset("ai_max_runs_per_day", "9000")
    setset("ai_run_retention_days", "30")
    setset("ai_killed", "on")

    res = p4_ai.audit_ai_egress_governance()
    codes = {f["code"] for f in res["findings"]}
    assert "AI_EGRESS_INSECURE_HTTP" in codes
    assert "AI_EGRESS_UNRESTRICTED_PUBLIC" in codes
    assert "AI_GOLDEN_AGREEMENT_LOW" in codes
    assert "AI_QUOTA_UNBOUNDED" in codes
    assert "AI_AUDIT_RETENTION_SHORT" in codes
    assert "AI_KILL_SWITCH_ACTIVE" in codes
    assert res["summary"]["score"] == 48


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_grc, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch.object(p4_grc, "require", return_value=None):
        r_json = client.get("/api/v1/compliance/ai-egress-governance-audit")
        assert r_json.status_code == 200
        assert r_json.json()["summary"]["score"] == 100

        r_md = client.get("/api/v1/compliance/ai-egress-governance-audit?format=md")
        assert r_md.status_code == 200
        assert "AI Egress, Model Provenance & Guardrail Governance Audit" in r_md.text
