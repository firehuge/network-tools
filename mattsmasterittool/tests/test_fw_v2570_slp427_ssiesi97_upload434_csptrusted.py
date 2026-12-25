"""Tests for Firewall Suite FWV147A-FWV147D."""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    MODULES,
    fw_enterprise_slp_udp427_cve202329552_ripv1_udp520_amp_fw_auditor as FWV147A,
    fw_enterprise_http_ssi_esi_template_cwe97_edge_waf_auditor as FWV147B,
    fw_enterprise_http_polyglot_upload_cwe434_magic_byte_waf_auditor as FWV147C,
    fw_enterprise_http_csp_strict_dynamic_trusted_types_waf_auditor as FWV147D,
)


def test_fwv147_modules_registered_and_servicenow_last():
    assert MODULES[-1] == "servicenow"
    for name in (
        "fw_enterprise_slp_udp427_cve202329552_ripv1_udp520_amp_fw_auditor",
        "fw_enterprise_http_ssi_esi_template_cwe97_edge_waf_auditor",
        "fw_enterprise_http_polyglot_upload_cwe434_magic_byte_waf_auditor",
        "fw_enterprise_http_csp_strict_dynamic_trusted_types_waf_auditor",
    ):
        assert name in MODULES


def test_fwv147_audit_scoring_and_markdown_reports():
    app = FastAPI()
    for mod, slug in (
        (FWV147A, "slp427-ripv1-udp520-amp-fw-sec"),
        (FWV147B, "http-ssi-esi-cwe97-sec"),
        (FWV147C, "http-polyglot-upload-cwe434-sec"),
        (FWV147D, "http-csp-strict-trusted-types-sec"),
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
