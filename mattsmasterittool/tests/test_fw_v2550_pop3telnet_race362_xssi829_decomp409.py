"""Tests for Milestone 145th Firewall Suite FWV145A-FWV145D."""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    MODULES,
    fw_enterprise_cleartext_pop3_110_imap_143_telnet_23_fw_auditor as FWV145A,
    fw_enterprise_http_race_toctou_cwe362_single_pkt_waf_auditor as FWV145B,
    fw_enterprise_http_xssi_jsonp_callback_cwe829_waf_auditor as FWV145C,
    fw_enterprise_http_decompression_bomb_cwe409_waf_auditor as FWV145D,
)


def test_fwv145_modules_registered_and_servicenow_last():
    assert MODULES[-1] == "servicenow"
    for name in (
        "fw_enterprise_cleartext_pop3_110_imap_143_telnet_23_fw_auditor",
        "fw_enterprise_http_race_toctou_cwe362_single_pkt_waf_auditor",
        "fw_enterprise_http_xssi_jsonp_callback_cwe829_waf_auditor",
        "fw_enterprise_http_decompression_bomb_cwe409_waf_auditor",
    ):
        assert name in MODULES


def test_fwv145_audit_scoring_and_markdown_reports():
    app = FastAPI()
    for mod, slug in (
        (FWV145A, "cleartext-pop3-imap-telnet-fw-sec"),
        (FWV145B, "http-race-toctou-cwe362-sec"),
        (FWV145C, "http-xssi-jsonp-cwe829-sec"),
        (FWV145D, "http-decomp-bomb-cwe409-sec"),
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
