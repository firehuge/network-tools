import os
import sys
import tempfile
import time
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
from app.p4 import grc as p4_grc
from app.p4 import inbound_webhooks, tenancy


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_api_token_webhook.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        with adb.conn() as c:
            c.executescript(tenancy.SCHEMA)
            c.executescript(inbound_webhooks.SCHEMA)
        yield db_path


def test_clean_empty_integrations_score_100(isolated_db):
    res = p4_grc.audit_api_token_webhook()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_token_and_webhook_security_gaps(isolated_db):
    now_ts = time.time()
    adb.ex(
        "INSERT INTO api_tokens(token_hash, client_id, org_id, scopes, exp) VALUES('h1', 'legacy-sync', 1, '*', ?)",
        (now_ts - 86400,),
    )
    adb.ex(
        "INSERT INTO api_tokens(token_hash, client_id, org_id, scopes, exp) VALUES('h2', 'long-lived', 1, 'compliance:read', ?)",
        (now_ts + 400 * 86400,),
    )
    hk_id = adb.ex(
        "INSERT INTO webhooks(org_id, url, secret_enc, events, active, created_by, ts) "
        "VALUES(1, 'http://198.51.100.10/hook', '', '*', 1, 'admin', '2026-12-24T00:00:00Z')"
    )
    adb.ex(
        "INSERT INTO webhook_deliveries(hook_id, event, ts, status, code, attempts, body) "
        "VALUES(?, 'alert.created', '2026-12-24T00:00:00Z', 'failed', 502, 3, 'bad gateway')",
        (hk_id,),
    )
    adb.ex(
        "INSERT INTO inbound_webhooks(org_id, name, source, secret_enc, active, created_by, ts) "
        "VALUES(1, 'SIEM Ingest', 'siem', '', 1, 'admin', '2026-12-24T00:00:00Z')"
    )

    res = p4_grc.audit_api_token_webhook()
    codes = {f["code"] for f in res["findings"]}
    assert "API_TOKEN_EXPIRED_STILL_STORED" in codes
    assert "API_TOKEN_WILDCARD_SCOPE" in codes
    assert "API_TOKEN_EXCESSIVE_TTL" in codes
    assert "WEBHOOK_PLAINTEXT_HTTP" in codes
    assert "WEBHOOK_UNSIGNED" in codes
    assert "WEBHOOK_WILDCARD_EVENTS" in codes
    assert "WEBHOOK_HIGH_FAILURE_RATE" in codes
    assert "INBOUND_WEBHOOK_UNSIGNED" in codes
    assert res["summary"]["score"] < 50


def test_healthy_tokens_and_webhooks_pass_cleanly(isolated_db):
    now_ts = time.time()
    adb.ex(
        "INSERT INTO api_tokens(token_hash, client_id, org_id, scopes, exp) VALUES('h3', 'ci-reader', 1, 'compliance:read', ?)",
        (now_ts + 30 * 86400,),
    )
    hk_id = adb.ex(
        "INSERT INTO webhooks(org_id, url, secret_enc, events, active, created_by, ts) "
        "VALUES(1, 'https://198.51.100.20/hook', 'enc:v1:abc', 'alert.created,incident.closed', 1, 'admin', '2026-12-24T00:00:00Z')"
    )
    adb.ex(
        "INSERT INTO webhook_deliveries(hook_id, event, ts, status, code, attempts, body) "
        "VALUES(?, 'alert.created', '2026-12-24T00:00:00Z', 'ok', 200, 1, 'ok')",
        (hk_id,),
    )
    adb.ex(
        "INSERT INTO inbound_webhooks(org_id, name, source, secret_enc, active, created_by, ts) "
        "VALUES(1, 'Signed SIEM', 'siem', 'enc:v1:xyz', 1, 'admin', '2026-12-24T00:00:00Z')"
    )
    res = p4_grc.audit_api_token_webhook()
    assert res["summary"]["score"] == 100
    assert res["summary"]["findings_total"] == 0


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_grc, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch.object(p4_grc, "require", return_value=None):
        r_json = client.get("/api/v1/compliance/api-token-webhook-audit")
        assert r_json.status_code == 200
        body = r_json.json()
        assert body["summary"]["score"] == 100
        assert "audited_at" in body

        r_md = client.get("/api/v1/compliance/api-token-webhook-audit?format=md")
        assert r_md.status_code == 200
        assert "API Token Lifecycle & Webhook Security Governance Audit" in r_md.text
