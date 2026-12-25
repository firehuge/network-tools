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
from app.main_p2 import setset
from app.p4 import sso as p4_sso


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_sso_audit.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        yield db_path


def test_clean_disabled_sso_scores_100(isolated_db):
    res = p4_sso.audit_sso_federation_security()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_insecure_oidc_saml_and_scim_misconfigs(isolated_db):
    setset("sso_oidc_enabled", "on")
    setset("sso_oidc_issuer", "http://idp.example.invalid")
    setset("sso_oidc_allow_admin", "on")
    setset("sso_saml_enabled", "on")
    setset("sso_saml_idp_sso_url", "http://saml.example.invalid/sso")
    setset("sso_scim_enabled", "on")

    res = p4_sso.audit_sso_federation_security()
    codes = {f["code"] for f in res["findings"]}
    assert "SSO_INSECURE_ENDPOINT_HTTP" in codes
    assert "SSO_IDP_ADMIN_ELEVATION_ENABLED" in codes
    assert "SSO_SAML_MISSING_IDP_CERT" in codes
    assert "SSO_SCIM_MISSING_TOKEN" in codes
    assert "SSO_EMPTY_GROUP_MAP" in codes
    assert res["summary"]["score"] < 40


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_sso, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch("app.main.require", return_value=None):
        r_json = client.get("/api/v1/compliance/sso-federation-security-audit")
        assert r_json.status_code == 200
        assert r_json.json()["summary"]["score"] == 100

        r_md = client.get("/api/v1/compliance/sso-federation-security-audit?format=md")
        assert r_md.status_code == 200
        assert "SSO, OIDC, SAML 2.0 & SCIM Federation Security Audit" in r_md.text
