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
from app.p4 import atrest as p4_atrest


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_atrest_audit.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        yield db_path


def test_encrypted_posture_scores_100(isolated_db):
    mock_posture = {
        "status": "encrypted",
        "db_encrypted": True,
        "disk_encrypted": True,
        "cloud_attested": False,
        "cloud_note": "",
        "db_backend": "sqlcipher",
        "db_backend_ready": True,
        "db_backend_tls": "",
    }
    with patch.object(p4_atrest, "assess", return_value=mock_posture):
        res = p4_atrest.audit_encryption_at_rest_custody()
        assert res["summary"]["score"] == 100
        assert res["summary"]["grade"] == "A"
        assert res["summary"]["findings_total"] == 0


def test_detects_unencrypted_and_unverified_pg_tls(isolated_db):
    mock_posture = {
        "status": "unencrypted",
        "db_encrypted": False,
        "disk_encrypted": False,
        "cloud_attested": False,
        "cloud_note": "",
        "db_backend": "postgresql",
        "db_backend_ready": False,
        "db_backend_tls": "prefer",
    }
    with patch.object(p4_atrest, "assess", return_value=mock_posture):
        res = p4_atrest.audit_encryption_at_rest_custody()
        codes = {f["code"] for f in res["findings"]}
        assert "ATREST_UNENCRYPTED_DATASTORE" in codes
        assert "ATREST_BACKEND_NOT_READY" in codes
        assert "ATREST_PG_TLS_NOT_VERIFIED" in codes
        assert res["summary"]["score"] == 70


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    mock_posture = {
        "status": "attested",
        "db_encrypted": False,
        "disk_encrypted": False,
        "cloud_attested": True,
        "cloud_note": "EBS KMS cmk-demo-key",
        "db_backend": "sqlite",
        "db_backend_ready": True,
        "db_backend_tls": "",
    }
    with patch.object(p4_atrest, "assess", return_value=mock_posture), \
         patch.object(p4_atrest, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch("app.main.require", return_value=None):
        r_json = client.get("/api/v1/compliance/encryption-at-rest-audit")
        assert r_json.status_code == 200
        assert r_json.json()["summary"]["score"] == 100

        r_md = client.get("/api/v1/compliance/encryption-at-rest-audit?format=md")
        assert r_md.status_code == 200
        assert "Encryption-at-Rest & Database Key Custody Audit" in r_md.text
