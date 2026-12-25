"""Tests for Firewall Suite FWV141A-D (Finger/Ident Recon, Deserialization CWE-502, Command Injection CWE-78, Mass Assignment CWE-915)."""
from __future__ import annotations

import json
import pathlib

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_finger_tcp79_ident_tcp113_recon_fw_auditor as m_finger,
    fw_enterprise_http_command_injection_cwe78_shell_waf_auditor as m_cmdi,
    fw_enterprise_http_deserialization_cwe502_gadget_waf_auditor as m_deser,
    fw_enterprise_http_mass_assignment_cwe915_bola_api_waf_auditor as m_mass,
)

MODULES = [
    (m_finger, "finger-tcp79-ident-tcp113-sec", "finger_79_blocked"),
    (m_deser, "http-deserialization-cwe502-sec", "java_serial_magic_blocked"),
    (m_cmdi, "http-command-injection-cwe78-sec", "shell_chaining_blocked"),
    (m_mass, "http-mass-assignment-cwe915-sec", "privileged_fields_denied"),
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


def test_openapi_v1_contains_fwv141_routes():
    spec_path = pathlib.Path("docs/api/openapi-v1.json")
    data = json.loads(spec_path.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for _mod, slug, _k in MODULES:
        key = f"/api/v1/network/{slug}/audit"
        assert key in paths, f"Missing OpenAPI route: {key}"
        assert "post" in paths[key]
