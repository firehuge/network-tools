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
from app.p4 import threat_intel as p4_ti


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_ti_ioc.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        yield db_path


def test_clean_empty_threat_intel_scores_100(isolated_db):
    res = p4_ti.audit_threat_intel_ioc_hygiene()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_stale_provider_high_risk_ip_and_asset_ioc_match(isolated_db):
    p4_ti._ensure_ioc_table()
    adb.ex(
        "INSERT INTO threat_intel_providers(org_id, provider, enabled, max_age_days, updated_at) "
        "VALUES(1, 'abuseipdb', 1, 365, '2026-12-25T00:00:00Z')"
    )
    adb.ex(
        "INSERT INTO threat_intel_cache(org_id, ip, provider, risk_level, confidence_score, checked_at, expires_at) "
        "VALUES(1, '203.0.113.55', 'abuseipdb', 'malicious', 95, '2026-12-25T00:00:00Z', '2026-12-26T00:00:00Z')"
    )
    adb.ex(
        "INSERT INTO assets(name, ip, type) VALUES('edge-jump-01', '198.51.100.77', 'server')"
    )
    adb.ex(
        "INSERT INTO threat_intel_iocs(org_id, feed, ioc_type, ioc_value, malware_family, confidence, synced_at) "
        "VALUES(1, 'threatfox', 'ip', '198.51.100.77', 'c2-beacon', 90, '2026-12-25T00:00:00Z')"
    )

    res = p4_ti.audit_threat_intel_ioc_hygiene(max_provider_age_days=180)
    codes = {f["code"] for f in res["findings"]}
    assert "TI_PROVIDER_STALE_WINDOW" in codes
    assert "TI_HIGH_RISK_IP_HITS" in codes
    assert "TI_ASSET_IOC_MATCH" in codes
    assert res["summary"]["asset_ioc_matches"] == 1
    assert res["summary"]["score"] == 70


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch("app.main.user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch("app.main.require", return_value=None):
        r_json = client.get("/api/v1/compliance/threat-intel-ioc-audit")
        assert r_json.status_code == 200
        assert r_json.json()["summary"]["score"] == 100

        r_md = client.get("/api/v1/compliance/threat-intel-ioc-audit?format=md")
        assert r_md.status_code == 200
        assert "Threat-Intel IOC Correlation & Reputation Hygiene Audit" in r_md.text
