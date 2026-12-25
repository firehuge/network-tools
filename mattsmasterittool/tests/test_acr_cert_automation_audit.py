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
from app.p4 import cert_radar, certauto
from app.p4 import sbom as p4_sbom


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_acr_cert_automation.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        cert_radar.migrate()
        with adb.conn() as c:
            c.executescript(certauto.SCHEMA)
        yield db_path


def test_clean_empty_acr_scores_100(isolated_db):
    res = p4_sbom.audit_acr_cert_automation()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_ct_shadow_milestone_and_acr_push_gaps(isolated_db):
    soon = (datetime.now(timezone.utc) + timedelta(days=10)).strftime("%Y-%m-%d")
    adb.ex(
        "INSERT INTO cert_ct_discoveries(org_id, domain, cert_sha256, common_name, issuer, not_after, tracked_in_cmdb, discovered_at) "
        "VALUES(1, 'example.test', 'sha256-aaa', 'shadow.example.test', 'LetEncrypt', ?, 0, '2026-12-24T00:00:00Z')",
        (soon,),
    )
    adb.ex(
        "INSERT INTO cert_renewal_milestones(org_id, cert_key, cert_name, device_name, status, target_date, owner, updated_at) "
        "VALUES(1, 'k1', 'vpn-gw-cert', 'edge-fw-01', 'planned', '2025-06-01', '', '2026-12-24T00:00:00Z')"
    )
    adb.ex(
        "INSERT INTO certauto_runs(org_id, asset_id, kind, host, port, verdict, status, who, ts) "
        "VALUES(1, 51, 'panos', '198.51.100.10', 443, 'fail', 'failed', 'svc-ops', '2026-12-24T00:00:00Z')"
    )
    adb.ex(
        "INSERT INTO certauto_pushes(org_id, asset_id, cert_id, change_id, kind, object_name, sha256, status, who, ts, rolled_back_ts) "
        "VALUES(1, 51, 10, NULL, 'panos', 'vpn-cert', 'sha256-bbb', 'rolled_back', 'svc-ops', '2026-12-24T00:00:00Z', '2026-12-24T00:05:00Z')"
    )

    res = p4_sbom.audit_acr_cert_automation()
    codes = {f["code"] for f in res["findings"]}
    assert "ACR_CT_SHADOW_CERT_UNTRACKED" in codes
    assert "ACR_CT_CERT_EXPIRING" in codes
    assert "ACR_RENEWAL_MILESTONE_OVERDUE" in codes
    assert "ACR_RENEWAL_MISSING_OWNER" in codes
    assert "ACR_RUN_FAILED" in codes
    assert "ACR_PUSH_FAILED_OR_ROLLED_BACK" in codes
    assert "ACR_PUSH_NO_CHANGE_TICKET" in codes
    assert res["summary"]["score"] < 50


def test_healthy_acr_passes_cleanly(isolated_db):
    far = (datetime.now(timezone.utc) + timedelta(days=120)).strftime("%Y-%m-%d")
    adb.ex(
        "INSERT INTO cert_ct_discoveries(org_id, domain, cert_sha256, common_name, issuer, not_after, tracked_in_cmdb, discovered_at) "
        "VALUES(1, 'example.test', 'sha256-ccc', 'www.example.test', 'InternalCA', ?, 1, '2026-12-24T00:00:00Z')",
        (far,),
    )
    adb.ex(
        "INSERT INTO cert_renewal_milestones(org_id, cert_key, cert_name, device_name, status, target_date, owner, updated_at) "
        "VALUES(1, 'k2', 'www-cert', 'web-01', 'planned', ?, 'svc-ops', '2026-12-24T00:00:00Z')",
        (far,),
    )
    adb.ex(
        "INSERT INTO certauto_runs(org_id, asset_id, kind, host, port, verdict, status, who, ts) "
        "VALUES(1, 54, 'nginx', '198.51.100.20', 443, 'ok', 'completed', 'svc-ops', '2026-12-24T00:00:00Z')"
    )
    adb.ex(
        "INSERT INTO certauto_pushes(org_id, asset_id, cert_id, change_id, kind, object_name, sha256, status, who, ts, rolled_back_ts) "
        "VALUES(1, 54, 11, 42, 'nginx', 'www-cert', 'sha256-ccc', 'completed', 'svc-ops', '2026-12-24T00:00:00Z', '')"
    )
    res = p4_sbom.audit_acr_cert_automation()
    assert res["summary"]["score"] == 100
    assert res["summary"]["findings_total"] == 0


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_sbom, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch.object(p4_sbom, "require", return_value=None):
        r_json = client.get("/api/v1/sbom/acr-cert-automation-audit")
        assert r_json.status_code == 200
        body = r_json.json()
        assert body["summary"]["score"] == 100
        assert "audited_at" in body

        r_md = client.get("/api/v1/sbom/acr-cert-automation-audit?format=md")
        assert r_md.status_code == 200
        assert "Automated Certificate Renewal (ACR) & CT Shadow-Cert Audit" in r_md.text
