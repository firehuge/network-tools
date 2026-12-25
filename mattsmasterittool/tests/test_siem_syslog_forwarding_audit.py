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
from app.p4 import grc as p4_grc


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_siem_fwd.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        yield db_path


def test_clean_unconfigured_siem_scores_100(isolated_db):
    res = p4_grc.audit_siem_syslog_forwarding()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_plaintext_delivery_error_and_backlog_lag(isolated_db):
    adb.ex("INSERT OR REPLACE INTO settings(k, v) VALUES('audit_fwd_enabled', '1')")
    adb.ex("INSERT OR REPLACE INTO settings(k, v) VALUES('audit_fwd_host', '192.0.2.55')")
    adb.ex("INSERT OR REPLACE INTO settings(k, v) VALUES('audit_fwd_proto', 'udp')")
    adb.ex("INSERT OR REPLACE INTO settings(k, v) VALUES('audit_fwd_last_id', '1')")
    adb.ex("INSERT OR REPLACE INTO settings(k, v) VALUES('audit_fwd_status', 'connection refused by collector')")
    adb.ex("INSERT INTO audit(id, ts, who, action) VALUES(900, '2026-12-25T00:00:00Z', 'svc-ops', 'login')")

    res = p4_grc.audit_siem_syslog_forwarding(max_lag_rows=500)
    codes = {f["code"] for f in res["findings"]}
    assert "SIEM_FWD_PLAINTEXT_TRANSPORT" in codes
    assert "SIEM_FWD_DELIVERY_ERROR" in codes
    assert "SIEM_FWD_BACKLOG_LAG" in codes
    assert res["summary"]["score"] <= 65


def test_healthy_tls_siem_forwarding_passes_cleanly(isolated_db):
    adb.ex("INSERT OR REPLACE INTO settings(k, v) VALUES('audit_fwd_enabled', '1')")
    adb.ex("INSERT OR REPLACE INTO settings(k, v) VALUES('audit_fwd_host', 'siem.example.invalid')")
    adb.ex("INSERT OR REPLACE INTO settings(k, v) VALUES('audit_fwd_proto', 'tls')")
    adb.ex("INSERT OR REPLACE INTO settings(k, v) VALUES('audit_fwd_last_id', '100')")
    adb.ex("INSERT OR REPLACE INTO settings(k, v) VALUES('audit_fwd_status', 'ok')")
    adb.ex("INSERT INTO audit(id, ts, who, action) VALUES(105, '2026-12-25T00:00:00Z', 'svc-ops', 'login')")

    res = p4_grc.audit_siem_syslog_forwarding(max_lag_rows=500)
    assert res["summary"]["score"] == 100
    assert res["summary"]["findings_total"] == 0


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_grc, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch.object(p4_grc, "require", return_value=None):
        r_json = client.get("/api/v1/compliance/siem-syslog-forwarding-audit")
        assert r_json.status_code == 200
        assert r_json.json()["summary"]["score"] == 100

        r_md = client.get("/api/v1/compliance/siem-syslog-forwarding-audit?format=md")
        assert r_md.status_code == 200
        assert "SIEM Syslog Forwarding, TLS Transport & Audit Backlog Audit" in r_md.text
