"""Tests for Firewall Suite FWV138A-D (rsh/rlogin/rexec, SOAP XXE/Billion Laughs, SSTI CWE-1336, Clickjacking XFO/COOP)."""
from __future__ import annotations

import json
import pathlib

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_http_clickjacking_xfo_frame_ancestors_waf_auditor as m_click,
    fw_enterprise_http_ssti_template_injection_cwe1336_waf_auditor as m_ssti,
    fw_enterprise_rsh_rlogin_rexec_legacy_cleartext_fw_auditor as m_rsh,
    fw_enterprise_soap_xml_xxe_billion_laughs_waf_auditor as m_soap,
)

MODULES = [
    (m_rsh, "rsh-rlogin-rexec-cleartext-sec", "tcp_512_514_blocked"),
    (m_soap, "soap-xml-xxe-billion-laughs-sec", "soap_dtd_xxe_blocked"),
    (m_ssti, "http-ssti-template-cwe1336-sec", "jinja_twig_expr_blocked"),
    (m_click, "http-clickjacking-xfo-coop-sec", "xfo_deny_or_sameorigin"),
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


def test_openapi_v1_contains_fwv138_routes():
    spec_path = pathlib.Path("docs/api/openapi-v1.json")
    data = json.loads(spec_path.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _mod, slug, _k in MODULES:
        key = f"/api/v1/network/{slug}/audit"
        assert key in paths, f"Missing OpenAPI route: {key}"
        assert "post" in paths[key]
