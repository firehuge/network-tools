"""Tests for Milestone 140th Firewall Suite FWV140A-D (XDMCP/X11/VNC, IPP/CUPS/LPD, Prototype Pollution CWE-1321, Path Traversal CWE-22)."""
from __future__ import annotations

import json
import pathlib

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_http_path_traversal_cwe22_zip_slip_waf_auditor as m_path,
    fw_enterprise_http_prototype_pollution_cwe1321_api_waf_auditor as m_proto,
    fw_enterprise_ipp_tcp631_lpd_tcp515_print_spool_fw_auditor as m_ipp,
    fw_enterprise_xdmcp_udp177_x11_tcp6000_vnc_fw_auditor as m_xdmcp,
)

MODULES = [
    (m_xdmcp, "xdmcp-x11-vnc-cleartext-sec", "xdmcp_177_blocked"),
    (m_ipp, "ipp-cups-lpd-print-spool-sec", "cups_udp_631_blocked"),
    (m_proto, "http-prototype-pollution-cwe1321-sec", "dunder_proto_json_blocked"),
    (m_path, "http-path-traversal-cwe22-sec", "dotdot_canonicalized_blocked"),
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


def test_openapi_v1_contains_fwv140_routes():
    spec_path = pathlib.Path("docs/api/openapi-v1.json")
    data = json.loads(spec_path.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _mod, slug, _k in MODULES:
        key = f"/api/v1/network/{slug}/audit"
        assert key in paths, f"Missing OpenAPI route: {key}"
        assert "post" in paths[key]
