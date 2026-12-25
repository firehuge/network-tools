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
from app.p4 import eol_radar as p4_eol


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_eol_audit.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        yield db_path


def test_clean_empty_eol_inventory_scores_100(isolated_db):
    res = p4_eol.audit_eol_lifecycle_risk()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_expired_asset_stale_catalog_and_insecure_feed(isolated_db):
    adb.ex(
        "INSERT INTO eol_catalog_entries(product, cycle, display_name, eol_date, imported_at) "
        "VALUES('ubuntu', '20.04', 'Ubuntu 20.04', '2025-05-31', '2026-01-01T00:00:00Z')"
    )
    adb.ex(
        "INSERT INTO eol_import_runs(org_id, source, product_count, entry_count, sha256, actor, created_at) "
        "VALUES(1, 'manual_upload', 1, 1, 'deadbeef', 'svc-ops', '2025-01-01T00:00:00Z')"
    )
    adb.ex(
        "INSERT INTO eol_feed_config(org_id, live_feed_enabled, feed_base_url, updated_by, updated_at) "
        "VALUES(1, 1, 'http://untrusted.example.invalid/api', 'svc-ops', '2026-12-25T00:00:00Z')"
    )
    adb.ex(
        "INSERT INTO assets(name, ip, os_version, type) VALUES('legacy-web-01', '192.0.2.44', 'Ubuntu 20.04 LTS', 'server')"
    )

    res = p4_eol.audit_eol_lifecycle_risk()
    codes = {f["code"] for f in res["findings"]}
    assert "EOL_FEED_INSECURE_URL" in codes
    assert "EOL_CATALOG_STALE" in codes
    assert "EOL_ASSET_UNSUPPORTED_SYSTEM" in codes
    assert res["summary"]["expired_assets"] == 1
    assert res["summary"]["score"] == 65


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_eol, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch("app.main.require", return_value=None):
        r_json = client.get("/api/v1/compliance/eol-lifecycle-risk-audit")
        assert r_json.status_code == 200
        assert r_json.json()["summary"]["score"] == 100

        r_md = client.get("/api/v1/compliance/eol-lifecycle-risk-audit?format=md")
        assert r_md.status_code == 200
        assert "End-of-Life (EoL) & Unsupported System Lifecycle Risk Audit" in r_md.text
