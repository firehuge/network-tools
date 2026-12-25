"""Tests for Firewall Suite FWV139A-D (Chargen/Echo UDP Amp, rsync TCP 873, HTTP CRLF CWE-113, NoSQL CWE-943)."""
from __future__ import annotations

import json
import pathlib

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_chargen_echo_discard_udp_amp_fw_auditor as m_chargen,
    fw_enterprise_http_crlf_response_splitting_cwe113_waf_auditor as m_crlf,
    fw_enterprise_http_nosql_injection_cwe943_api_waf_auditor as m_nosql,
    fw_enterprise_rsync_tcp873_unauth_daemon_storage_fw_auditor as m_rsync,
)

MODULES = [
    (m_chargen, "chargen-echo-udp-amp-sec", "chargen_19_blocked"),
    (m_rsync, "rsync-tcp873-daemon-storage-sec", "tcp_873_untrusted_blocked"),
    (m_crlf, "http-crlf-splitting-cwe113-sec", "crlf_encoded_blocked"),
    (m_nosql, "http-nosql-injection-cwe943-sec", "where_function_js_blocked"),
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


def test_openapi_v1_contains_fwv139_routes():
    spec_path = pathlib.Path("docs/api/openapi-v1.json")
    data = json.loads(spec_path.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _mod, slug, _k in MODULES:
        key = f"/api/v1/network/{slug}/audit"
        assert key in paths, f"Missing OpenAPI route: {key}"
        assert "post" in paths[key]
