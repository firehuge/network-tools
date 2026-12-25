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
from app.p4 import inbound_webhooks as p4_inwh


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_inwh_audit.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        yield db_path


def test_clean_empty_inbound_webhooks_scores_100(isolated_db):
    res = p4_inwh.audit_inbound_webhook_security()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_missing_secret_overdue_rotation_dormant_and_missing_source(isolated_db):
    adb.ex(
        "INSERT INTO inbound_webhooks(id, org_id, name, source, secret_enc, active, created_by, ts, last_used) "
        "VALUES(1, 1, 'legacy-alert-hook', '', '', 1, 'svc-ops', '2025-01-01T00:00:00Z', '')"
    )
    res = p4_inwh.audit_inbound_webhook_security(max_secret_age_days=180, max_unused_days=90)
    codes = {f["code"] for f in res["findings"]}
    assert "INWH_MISSING_SECRET" in codes
    assert "INWH_MISSING_SOURCE_ATTRIBUTION" in codes
    assert "INWH_SECRET_ROTATION_OVERDUE" in codes
    assert "INWH_DORMANT_ACTIVE_HOOK" in codes
    assert res["summary"]["score"] == 76


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_inwh, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch("app.main.require", return_value=None):
        r_json = client.get("/api/v1/compliance/inbound-webhook-security-audit")
        assert r_json.status_code == 200
        assert r_json.json()["summary"]["score"] == 100

        r_md = client.get("/api/v1/compliance/inbound-webhook-security-audit?format=md")
        assert r_md.status_code == 200
        assert "Inbound HMAC Webhook Security & Secret Hygiene Audit" in r_md.text
