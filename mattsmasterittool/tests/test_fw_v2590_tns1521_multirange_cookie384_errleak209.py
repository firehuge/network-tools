"""Tests for Firewall Suite FWV149A-FWV149D."""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    MODULES,
    fw_enterprise_oracle_tns_1521_sql_browser_udp1434_db_fw_auditor as FWV149A,
    fw_enterprise_http_multi_range_dos_cve20113192_waf_auditor as FWV149B,
    fw_enterprise_http_cookie_prefix_session_fixation_cwe384_waf_auditor as FWV149C,
    fw_enterprise_http_banner_stacktrace_error_leak_cwe209_waf_auditor as FWV149D,
)


def test_fwv149_modules_registered_and_servicenow_last():
    assert MODULES[-1] == "servicenow"
    for name in (
        "fw_enterprise_oracle_tns_1521_sql_browser_udp1434_db_fw_auditor",
        "fw_enterprise_http_multi_range_dos_cve20113192_waf_auditor",
        "fw_enterprise_http_cookie_prefix_session_fixation_cwe384_waf_auditor",
        "fw_enterprise_http_banner_stacktrace_error_leak_cwe209_waf_auditor",
    ):
        assert name in MODULES


def test_fwv149_audit_scoring_and_markdown_reports():
    app = FastAPI()
    for mod, slug in (
        (FWV149A, "oracle-tns1521-sql-browser1434-fw-sec"),
        (FWV149B, "http-multi-range-dos-sec"),
        (FWV149C, "http-cookie-prefix-cwe384-sec"),
        (FWV149D, "http-banner-error-leak-cwe209-sec"),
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
