import os
import sys
import tempfile
from datetime import datetime, timezone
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
from app.p4 import cloud_posture, cloudposture, enterprise_connectors, evidence_auto
from app.p4 import sbom as p4_sbom


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_cloud_posture_evidence.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        with adb.conn() as c:
            c.executescript(enterprise_connectors.SCHEMA)
            c.executescript(cloudposture.SCHEMA)
        cloud_posture.migrate()
        evidence_auto.migrate()
        yield db_path


def test_clean_empty_cloud_and_evidence_scores_100(isolated_db):
    res = p4_sbom.audit_cloud_posture_evidence()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_cloud_connector_posture_and_evidence_gaps(isolated_db):
    adb.ex(
        "INSERT INTO cloud_inv_connectors(org_id, provider, label, enabled, auth_mode, account_or_project, last_sync_at, last_status) "
        "VALUES(1, 'aws', 'prod-aws', 1, 'access_key', '111122223333', '2025-01-01T00:00:00Z', 'error')"
    )
    adb.ex(
        "INSERT INTO cloud_inv_posture_findings(org_id, run_id, provider, account_or_project, resource_id, resource_type, rule_id, domain, severity, status, summary, evaluated_at) "
        "VALUES(1, 1, 'aws', '111122223333', 's3-public-logs', 's3_bucket', 'CIS-2.1.5', 'storage', 'critical', 'fail', 'Public bucket ACL enabled', '2026-12-24T00:00:00Z')"
    )
    adb.ex(
        "INSERT INTO cloud_posture_findings(run_id, target_id, org_id, provider, service, check_id, title, resource_id, status, severity, checked_at) "
        "VALUES(1, 1, 1, 'azure', 'keyvault', 'AZ-KV-01', 'Soft delete disabled', 'kv-prod-01', 'fail', 'high', '2026-12-24T00:00:00Z')"
    )
    adb.ex(
        "INSERT INTO evidence_vault_artifacts(org_id, title, filename, media_type, file_kind, size_bytes, sha256, rel_path, uploaded_by, uploaded_ts, verified_ok) "
        "VALUES(1, 'Q4 Access Review', 'q4-review.pdf', 'application/pdf', 'pdf', 1024, '', 'ev/q4.pdf', 'svc-ops', '2026-12-24T00:00:00Z', 0)"
    )

    res = p4_sbom.audit_cloud_posture_evidence()
    codes = {f["code"] for f in res["findings"]}
    assert "CLOUD_CONNECTOR_ERROR" in codes
    assert "CLOUD_CONNECTOR_STALE_SYNC" in codes
    assert "CLOUD_CONNECTOR_STATIC_KEYS" in codes
    assert "CLOUD_POSTURE_CRITICAL_FAIL" in codes
    assert "CLOUD_POSTURE_HIGH_FAIL" in codes
    assert "EVIDENCE_INTEGRITY_FAILED" in codes
    assert "EVIDENCE_MISSING_SHA256" in codes
    assert "EVIDENCE_UNLINKED_ORPHAN" in codes
    assert res["summary"]["score"] < 50


def test_healthy_cloud_and_evidence_pass_cleanly(isolated_db):
    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    adb.ex(
        "INSERT INTO cloud_inv_connectors(org_id, provider, label, enabled, auth_mode, account_or_project, last_sync_at, last_status) "
        "VALUES(1, 'aws', 'prod-aws', 1, 'iam_role', '111122223333', ?, 'ok')",
        (now_iso,),
    )
    adb.ex(
        "INSERT INTO cloud_inv_posture_findings(org_id, run_id, provider, account_or_project, resource_id, resource_type, rule_id, domain, severity, status, summary, evaluated_at) "
        "VALUES(1, 1, 'aws', '111122223333', 's3-private', 's3_bucket', 'CIS-2.1.5', 'storage', 'critical', 'pass', 'Block public access enabled', ?)",
        (now_iso,),
    )
    aid = adb.ex(
        "INSERT INTO evidence_vault_artifacts(org_id, title, filename, media_type, file_kind, size_bytes, sha256, rel_path, uploaded_by, uploaded_ts, verified_ok) "
        "VALUES(1, 'SOC2 Evidence', 'soc2.pdf', 'application/pdf', 'pdf', 2048, 'deadbeef1234', 'ev/soc2.pdf', 'svc-ops', ?, 1)",
        (now_iso,),
    )
    adb.ex(
        "INSERT INTO evidence_vault_links(org_id, artifact_id, framework_key, control_id, linked_by, linked_ts) "
        "VALUES(1, ?, 'nist-800-53', 'AU-9', 'svc-ops', ?)",
        (aid, now_iso),
    )
    res = p4_sbom.audit_cloud_posture_evidence()
    assert res["summary"]["score"] == 100
    assert res["summary"]["findings_total"] == 0


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_sbom, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch.object(p4_sbom, "require", return_value=None):
        r_json = client.get("/api/v1/sbom/cloud-posture-evidence-audit")
        assert r_json.status_code == 200
        body = r_json.json()
        assert body["summary"]["score"] == 100
        assert "audited_at" in body

        r_md = client.get("/api/v1/sbom/cloud-posture-evidence-audit?format=md")
        assert r_md.status_code == 200
        assert "Multi-Cloud Posture (CSPM) & Compliance Evidence Vault Integrity Audit" in r_md.text
