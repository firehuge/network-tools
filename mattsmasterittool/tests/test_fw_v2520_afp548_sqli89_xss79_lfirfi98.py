"""Tests for Firewall Suite FWV142A-D (AFP/NetBIOS/WINS, SQLi CWE-89, XSS CWE-79, LFI/RFI CWE-98)."""
from __future__ import annotations

import json
import pathlib

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_afp_tcp548_netbios_137_139_legacy_lan_fw_auditor as m_afp,
    fw_enterprise_http_lfi_rfi_cwe98_php_wrapper_waf_auditor as m_lfi,
    fw_enterprise_http_sql_injection_cwe89_blind_waf_auditor as m_sqli,
    fw_enterprise_http_xss_cwe79_dom_reflected_waf_auditor as m_xss,
)

MODULES = [
    (m_afp, "afp548-netbios137-wins42-sec", "netbios_137_139_blocked"),
    (m_sqli, "http-sql-injection-cwe89-sec", "union_stacked_sqli_blocked"),
    (m_xss, "http-xss-cwe79-dom-reflected-sec", "script_event_handlers_blocked"),
    (m_lfi, "http-lfi-rfi-cwe98-wrapper-sec", "stream_wrappers_blocked"),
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


def test_openapi_v1_contains_fwv142_routes():
    spec_path = pathlib.Path("docs/api/openapi-v1.json")
    data = json.loads(spec_path.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _mod, slug, _k in MODULES:
        key = f"/api/v1/network/{slug}/audit"
        assert key in paths, f"Missing OpenAPI route: {key}"
        assert "post" in paths[key]
