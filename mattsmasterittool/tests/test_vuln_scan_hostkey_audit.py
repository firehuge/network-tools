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
from app.p4 import vulnscan


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_vuln_scan_hostkey.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        with adb.conn() as c:
            c.executescript(vulnscan.SCHEMA)
        yield db_path


def test_clean_empty_vulnscan_scores_100(isolated_db):
    res = p4_grc.audit_vuln_scan_hostkey()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_kev_critical_epss_scan_failure_and_weak_hostkey(isolated_db):
    adb.ex(
        "INSERT INTO vs_findings(target_id, asset_id, cve, pkg, installed, fixed, cvss, epss, kev, status) "
        "VALUES(1, 51, 'CVE-2026-0001', 'openssl', '3.0.1', '3.0.15', 9.8, 0.92, 1, 'Open')"
    )
    adb.ex(
        "INSERT INTO vs_findings(target_id, asset_id, cve, pkg, installed, fixed, cvss, epss, kev, status) "
        "VALUES(1, 51, 'CVE-2026-0002', 'nginx', '1.22.0', '1.26.1', 9.1, 0.12, 0, 'Open')"
    )
    adb.ex(
        "INSERT INTO vs_findings(target_id, asset_id, cve, pkg, installed, fixed, cvss, epss, kev, status) "
        "VALUES(1, 51, 'CVE-2026-0003', 'curl', '7.88.0', '8.9.0', 7.5, 0.78, 0, 'Open')"
    )
    adb.ex(
        "INSERT INTO vs_runs(started, finished, who, targets, ok, failed) "
        "VALUES('2026-12-24T00:00:00Z', '2026-12-24T00:05:00Z', 'svc-ops', 10, 8, 2)"
    )
    adb.ex(
        "INSERT INTO vs_hostkeys(host, keytype, fp, first_seen) "
        "VALUES('198.51.100.30', 'ssh-dss', 'SHA256:weakfp', '2026-12-24T00:00:00Z')"
    )

    res = p4_grc.audit_vuln_scan_hostkey()
    codes = {f["code"] for f in res["findings"]}
    assert "VULN_OPEN_KEV" in codes
    assert "VULN_OPEN_CRITICAL_CVSS" in codes
    assert "VULN_HIGH_EPSS_EXPLOIT_RISK" in codes
    assert "VULN_SCAN_RUN_FAILURES" in codes
    assert "SSH_HOSTKEY_WEAK_ALGO" in codes
    assert res["summary"]["score"] < 55


def test_healthy_vulnscan_and_ed25519_hostkeys_pass(isolated_db):
    adb.ex(
        "INSERT INTO vs_findings(target_id, asset_id, cve, pkg, installed, fixed, cvss, epss, kev, status) "
        "VALUES(1, 54, 'CVE-2026-0009', 'zlib', '1.3.0', '1.3.1', 5.3, 0.02, 0, 'Closed')"
    )
    adb.ex(
        "INSERT INTO vs_runs(started, finished, who, targets, ok, failed) "
        "VALUES('2026-12-24T00:00:00Z', '2026-12-24T00:02:00Z', 'svc-ops', 10, 10, 0)"
    )
    adb.ex(
        "INSERT INTO vs_hostkeys(host, keytype, fp, first_seen) "
        "VALUES('198.51.100.31', 'ssh-ed25519', 'SHA256:strongfp', '2026-12-24T00:00:00Z')"
    )
    res = p4_grc.audit_vuln_scan_hostkey()
    assert res["summary"]["score"] == 100
    assert res["summary"]["findings_total"] == 0


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_grc, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch.object(p4_grc, "require", return_value=None):
        r_json = client.get("/api/v1/compliance/vuln-scan-hostkey-audit")
        assert r_json.status_code == 200
        body = r_json.json()
        assert body["summary"]["score"] == 100
        assert "audited_at" in body

        r_md = client.get("/api/v1/compliance/vuln-scan-hostkey-audit?format=md")
        assert r_md.status_code == 200
        assert "Vulnerability Scanner SLA (KEV/CVSS/EPSS) & SSH Host-Key Hygiene Audit" in r_md.text
