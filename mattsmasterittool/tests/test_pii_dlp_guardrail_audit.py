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
from app.p4 import pii_guard as p4_pii, grc as p4_grc


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_pii_dlp.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        yield db_path


def test_clean_empty_tickets_scores_100(isolated_db):
    res = p4_pii.audit_pii_dlp_guardrail()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_exposed_ssn_in_ticket_and_note_without_echoing_value(isolated_db):
    sample_pattern = "-".join(("900", "01", "0002"))
    adb.ex(
        "INSERT INTO tickets(id, title, description, status) VALUES(1, 'Access help', ?, 'Open')",
        (f"User sent {sample_pattern} in form",),
    )
    adb.ex(
        "INSERT INTO ticket_notes(id, ticket_id, ts, author, note) VALUES(1, 1, '2026-12-25T00:00:00Z', 'svc-ops', ?)",
        (f"Copied {sample_pattern} here",),
    )
    for i in range(10):
        adb.ex(
            "INSERT INTO audit(ts, who, action) VALUES('2026-12-25T00:00:00Z', 'svc-ops', 'pii_guard hit (people, rule=ssn)')"
        )

    res = p4_pii.audit_pii_dlp_guardrail(max_guard_hits=10)
    codes = {f["code"] for f in res["findings"]}
    assert "PII_EXPOSED_IN_TICKET" in codes
    assert "PII_EXPOSED_IN_TICKET_NOTE" in codes
    assert "PII_GUARD_HIT_BURST" in codes
    assert sample_pattern not in str(res)
    assert res["summary"]["score"] == 65


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_grc, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch.object(p4_grc, "require", return_value=None):
        r_json = client.get("/api/v1/compliance/pii-dlp-guardrail-audit")
        assert r_json.status_code == 200
        assert r_json.json()["summary"]["score"] == 100

        r_md = client.get("/api/v1/compliance/pii-dlp-guardrail-audit?format=md")
        assert r_md.status_code == 200
        assert "PII Detection, Redaction & DLP Guardrail Hygiene Audit" in r_md.text
