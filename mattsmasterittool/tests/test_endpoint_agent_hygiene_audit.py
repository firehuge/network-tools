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
from app.p4 import agent_scripts, agent_telemetry
from app.p4 import sbom as p4_sbom


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_endpoint_agent_hygiene.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        with adb.conn() as c:
            c.executescript(agent_telemetry.SCHEMA)
        agent_scripts.migrate()
        yield db_path


def test_clean_empty_endpoint_telemetry_scores_100(isolated_db):
    res = p4_sbom.audit_endpoint_agent_hygiene()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_hygiene_listener_cert_and_script_gaps(isolated_db):
    adb.ex(
        "INSERT INTO agent_hygiene(org_id, asset_id, kind, principal, detail, severity, collected_ts) "
        "VALUES(1, 51, 'sudoers_nopasswd', 'svc_deploy', 'ALL=(ALL) NOPASSWD: ALL', 'High', '2026-12-24T00:00:00Z')"
    )
    adb.ex(
        "INSERT INTO agent_listeners(org_id, asset_id, proto, bind_addr, port, process_name, state, collected_ts) "
        "VALUES(1, 51, 'tcp', '*', 6379, 'redis-server', 'LISTEN', '2026-12-24T00:00:00Z')"
    )
    adb.ex(
        "INSERT INTO agent_local_certs(org_id, asset_id, path, subject, issuer, not_after, days_left, collected_ts) "
        "VALUES(1, 51, '/etc/ssl/app.pem', 'CN=app.example.test', 'CN=LabCA', '2026-12-01', -23, '2026-12-24T00:00:00Z')"
    )
    adb.ex(
        "INSERT INTO agent_local_certs(org_id, asset_id, path, subject, issuer, not_after, days_left, collected_ts) "
        "VALUES(1, 51, '/etc/ssl/api.pem', 'CN=api.example.test', 'CN=LabCA', '2027-01-05', 12, '2026-12-24T00:00:00Z')"
    )
    adb.ex(
        "INSERT INTO agent_script_jobs(org_id, asset_id, script_id, script_slug, script_name, platform, risk_tier, script_sha256, script_body, ticket_ref, status, requested_by, requested_ts) "
        "VALUES(1, 51, 1, 'flush-fw', 'Flush Host Firewall', 'linux', 'destructive', 'abc123', 'echo ok', '', 'failed', 'admin', '2026-12-24T00:00:00Z')"
    )

    res = p4_sbom.audit_endpoint_agent_hygiene()
    codes = {f["code"] for f in res["findings"]}
    assert "AGENT_HYGIENE_HIGH_RISK" in codes
    assert "AGENT_RISKY_WILDCARD_LISTENER" in codes
    assert "AGENT_LOCAL_CERT_EXPIRED" in codes
    assert "AGENT_LOCAL_CERT_EXPIRING" in codes
    assert "AGENT_SCRIPT_MISSING_TICKET" in codes
    assert "AGENT_SCRIPT_JOB_FAILED" in codes
    assert res["summary"]["score"] < 50


def test_healthy_endpoints_pass_cleanly(isolated_db):
    adb.ex(
        "INSERT INTO agent_hygiene(org_id, asset_id, kind, principal, detail, severity, collected_ts) "
        "VALUES(1, 54, 'ssh_key', 'svc-ops', 'ed25519 key present', 'Info', '2026-12-24T00:00:00Z')"
    )
    adb.ex(
        "INSERT INTO agent_listeners(org_id, asset_id, proto, bind_addr, port, process_name, state, collected_ts) "
        "VALUES(1, 54, 'tcp', '127.0.0.1', 6379, 'redis-server', 'LISTEN', '2026-12-24T00:00:00Z')"
    )
    adb.ex(
        "INSERT INTO agent_local_certs(org_id, asset_id, path, subject, issuer, not_after, days_left, collected_ts) "
        "VALUES(1, 54, '/etc/ssl/web.pem', 'CN=web.example.test', 'CN=LabCA', '2027-11-01', 310, '2026-12-24T00:00:00Z')"
    )
    adb.ex(
        "INSERT INTO agent_script_jobs(org_id, asset_id, script_id, script_slug, script_name, platform, risk_tier, script_sha256, script_body, ticket_ref, status, requested_by, requested_ts) "
        "VALUES(1, 54, 1, 'patch-check', 'Patch Check', 'linux', 'remediation', 'def456', 'echo ok', 'CHG-1042', 'completed', 'admin', '2026-12-24T00:00:00Z')"
    )

    res = p4_sbom.audit_endpoint_agent_hygiene()
    assert res["summary"]["score"] == 100
    assert res["summary"]["findings_total"] == 0


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_sbom, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch.object(p4_sbom, "require", return_value=None):
        r_json = client.get("/api/v1/sbom/endpoint-agent-hygiene-audit")
        assert r_json.status_code == 200
        body = r_json.json()
        assert body["summary"]["score"] == 100
        assert "audited_at" in body

        r_md = client.get("/api/v1/sbom/endpoint-agent-hygiene-audit?format=md")
        assert r_md.status_code == 200
        assert "Endpoint Agent Hygiene, Listeners, Local Certificates & Script Governance Audit" in r_md.text
