"""Tests for Firewall Suite FWV143A-D (Gopher/WHOIS/Dict, CSRF CWE-352, SSRF/IMDS CWE-918, HPP CWE-235)."""
from __future__ import annotations

import json
import pathlib

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_gopher_tcp70_whois_tcp43_legacy_egress_fw_auditor as m_gopher,
    fw_enterprise_http_csrf_samesite_sec_fetch_cwe352_waf_auditor as m_csrf,
    fw_enterprise_http_parameter_pollution_hpp_cwe235_waf_auditor as m_hpp,
    fw_enterprise_http_ssrf_imds_cwe918_cloud_meta_waf_auditor as m_ssrf,
)

MODULES = [
    (m_gopher, "gopher70-whois43-dict2628-sec", "gopher_tcp70_blocked"),
    (m_csrf, "http-csrf-cwe352-origin-sec", "origin_referer_exact_match"),
    (m_ssrf, "http-ssrf-imds-cwe918-sec", "cloud_imds_urls_blocked"),
    (m_hpp, "http-param-pollution-hpp-cwe235-sec", "dup_query_keys_blocked"),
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


def test_openapi_v1_contains_fwv143_routes():
    spec_path = pathlib.Path("docs/api/openapi-v1.json")
    data = json.loads(spec_path.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _mod, slug, _k in MODULES:
        key = f"/api/v1/network/{slug}/audit"
        assert key in paths, f"Missing OpenAPI route: {key}"
        assert "post" in paths[key]
