"""Tests for Firewall Suite FWV137A-D (SAML2 XSW, NFSv4 krb5p, WebDAV RFC4918, Open Redirect CWE-601)."""
from __future__ import annotations

import json
import pathlib

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_http_open_redirect_cwe601_oauth_waf_auditor as m_redir,
    fw_enterprise_nfs4_rfc8881_kerberos_krb5p_storage_fw_auditor as m_nfs,
    fw_enterprise_saml2_xml_sig_wrapping_xsw_waf_auditor as m_saml,
    fw_enterprise_webdav_rfc4918_propfind_put_waf_auditor as m_dav,
)

MODULES = [
    (m_saml, "saml2-xml-sig-wrapping-xsw-sec", "dtd_xxe_blocked"),
    (m_nfs, "nfs4-rfc8881-kerberos-krb5p-sec", "legacy_portmapper_blocked"),
    (m_dav, "webdav-rfc4918-propfind-put-sec", "public_dav_methods_denied"),
    (m_redir, "http-open-redirect-cwe601-sec", "exact_host_allowlist"),
]


def test_evaluators_scoring_and_ui_md():
    app = FastAPI()
    for mod, slug, first_key in MODULES:
        mod.register(app)
        res = mod.evaluate_targets()
        assert res["auditor"] == slug
        assert res["total_targets"] == 3
        assert res["passing_targets"] == 1
        assert res["failing_targets"] == 2
        assert res["rows"][0]["score"] == 100
        assert res["rows"][0]["grade"] == "A"
        assert res["rows"][2]["score"] == 0
        assert res["rows"][2]["grade"] == "F"
        custom = mod.evaluate_targets([{"target": "custom.example.com", "ip": "192.0.2.99", "zone": "TEST", first_key: True}])
        assert custom["rows"][0]["score"] == 25

    client = TestClient(app)
    for _mod, slug, _k in MODULES:
        r_html = client.get(f"/network/{slug}")
        assert r_html.status_code == 200
        assert "scope='col'" in r_html.text
        r_md = client.get(f"/network/{slug}/report.md")
        assert r_md.status_code == 200
        assert "| Target |" in r_md.text


def test_openapi_v1_contains_fwv137_routes():
    spec_path = pathlib.Path("docs/api/openapi-v1.json")
    data = json.loads(spec_path.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _mod, slug, _k in MODULES:
        key = f"/api/v1/network/{slug}/audit"
        assert key in paths, f"Missing OpenAPI route: {key}"
        assert "post" in paths[key]
