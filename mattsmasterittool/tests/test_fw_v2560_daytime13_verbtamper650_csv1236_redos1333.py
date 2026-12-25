"""Tests for Firewall Suite FWV146A-FWV146D."""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    MODULES,
    fw_enterprise_daytime_13_time_37_sysstat_11_netstat_15_fw_auditor as FWV146A,
    fw_enterprise_http_verb_tampering_cwe650_method_override_waf_auditor as FWV146B,
    fw_enterprise_http_csv_formula_injection_cwe1236_dde_waf_auditor as FWV146C,
    fw_enterprise_http_redos_cwe1333_json_depth_dos_waf_auditor as FWV146D,
)


def test_fwv146_modules_registered_and_servicenow_last():
    assert MODULES[-1] == "servicenow"
    for name in (
        "fw_enterprise_daytime_13_time_37_sysstat_11_netstat_15_fw_auditor",
        "fw_enterprise_http_verb_tampering_cwe650_method_override_waf_auditor",
        "fw_enterprise_http_csv_formula_injection_cwe1236_dde_waf_auditor",
        "fw_enterprise_http_redos_cwe1333_json_depth_dos_waf_auditor",
    ):
        assert name in MODULES


def test_fwv146_audit_scoring_and_markdown_reports():
    app = FastAPI()
    for mod, slug in (
        (FWV146A, "daytime13-time37-sysstat11-netstat15-fw-sec"),
        (FWV146B, "http-verb-tamper-cwe650-sec"),
        (FWV146C, "http-csv-formula-cwe1236-sec"),
        (FWV146D, "http-redos-cwe1333-json-depth-sec"),
    ):
        mod.register(app)
        res = mod.run_audit({})
        assert res["count"] == 2
        assert res["items"][0]["score"] == 100
        assert res["items"][0]["grade"] == "A"
        assert res["items"][0]["findings"] == []
        assert res["items"][1]["score"] == 0
        assert res["items"][1]["grade"] == "F"
        assert len(res["items"][1]["findings"]) == 5

        client = TestClient(app)
        md = client.get(f"/network/{slug}/report.md")
        assert md.status_code == 200
        assert "Average Score:" in md.text
