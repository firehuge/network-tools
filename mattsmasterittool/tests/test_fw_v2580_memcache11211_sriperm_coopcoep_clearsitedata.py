"""Tests for Firewall Suite FWV148A-FWV148D."""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    MODULES,
    fw_enterprise_memcached_11211_cldap_udp389_amp_fw_auditor as FWV148A,
    fw_enterprise_http_sri_permissions_policy_browser_waf_auditor as FWV148B,
    fw_enterprise_http_coop_coep_xs_leaks_isolation_waf_auditor as FWV148C,
    fw_enterprise_http_referrer_policy_clear_site_data_waf_auditor as FWV148D,
)


def test_fwv148_modules_registered_and_servicenow_last():
    assert MODULES[-1] == "servicenow"
    for name in (
        "fw_enterprise_memcached_11211_cldap_udp389_amp_fw_auditor",
        "fw_enterprise_http_sri_permissions_policy_browser_waf_auditor",
        "fw_enterprise_http_coop_coep_xs_leaks_isolation_waf_auditor",
        "fw_enterprise_http_referrer_policy_clear_site_data_waf_auditor",
    ):
        assert name in MODULES


def test_fwv148_audit_scoring_and_markdown_reports():
    app = FastAPI()
    for mod, slug in (
        (FWV148A, "memcached11211-cldap389-amp-fw-sec"),
        (FWV148B, "http-sri-permissions-policy-sec"),
        (FWV148C, "http-coop-coep-xsleaks-sec"),
        (FWV148D, "http-referrer-clear-site-data-sec"),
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
