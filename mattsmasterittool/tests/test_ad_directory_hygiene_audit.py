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
from app.p4 import admgmt as p4_ad


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_ad_hygiene.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        yield db_path


def test_clean_empty_ad_directories_scores_100(isolated_db):
    res = p4_ad.audit_ad_directory_hygiene()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_plaintext_ldap_privileged_bind_unscoped_ou_and_stepup_burst(isolated_db):
    adb.ex(
        "INSERT INTO ad_dirs(id, org_id, name, url, bind_dn, ous, ca_file) "
        "VALUES(1, 1, 'corp-ad', 'ldap://192.0.2.10:389', 'CN=Administrator,CN=Users,DC=example,DC=invalid', 'DC=example,DC=invalid', '')"
    )
    for i in range(5):
        adb.ex("INSERT INTO ad_stepup_fail(username, ts) VALUES('svc-ops', '2026-12-25T00:00:00Z')")
    adb.ex(
        "INSERT INTO ad_audit(ts, actor, org_id, dir_id, action, target, result) "
        "VALUES('2026-12-25T00:00:00Z', 'svc-ops', 1, 1, 'reset_pw', 'CN=jdoe', 'denied: out of OU')"
    )

    res = p4_ad.audit_ad_directory_hygiene(max_stepup_fails=5)
    codes = {f["code"] for f in res["findings"]}
    assert "AD_DIR_PLAINTEXT_LDAP" in codes
    assert "AD_DIR_PRIVILEGED_BIND_DN" in codes
    assert "AD_DIR_UNSCOPED_OU" in codes
    assert "AD_STEPUP_AUTH_FAILURES" in codes
    assert "AD_AUDIT_FAILED_WRITES" in codes
    assert res["summary"]["score"] == 50


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_ad, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch("app.main.require", return_value=None):
        r_json = client.get("/api/v1/compliance/ad-directory-hygiene-audit")
        assert r_json.status_code == 200
        assert r_json.json()["summary"]["score"] == 100

        r_md = client.get("/api/v1/compliance/ad-directory-hygiene-audit?format=md")
        assert r_md.status_code == 200
        assert "Active Directory LDAPS, Bind Least-Privilege & Step-Up Hygiene Audit" in r_md.text
