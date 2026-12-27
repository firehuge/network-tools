"""Tests for Firewall Suite FWV157A-FWV157D."""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    MODULES,
    fw_enterprise_spamhaus_drop_feodo_kev_edl_blocklist_sync_fw_auditor as FWV157A,
    fw_enterprise_fluxcd_ghactions_oidc_gitops_egress_fw_auditor as FWV157B,
    fw_enterprise_activemq_61616_openwire_ibmmq_1414_mq_fw_auditor as FWV157C,
    fw_enterprise_weblogic_7001_t3_wildfly_9990_tomcat_mgr_appserver_fw_auditor as FWV157D,
)


def test_fwv157_modules_registered_and_servicenow_last():
    assert MODULES[-1] == "servicenow"
    for name in (
        "fw_enterprise_spamhaus_drop_feodo_kev_edl_blocklist_sync_fw_auditor",
        "fw_enterprise_fluxcd_ghactions_oidc_gitops_egress_fw_auditor",
        "fw_enterprise_activemq_61616_openwire_ibmmq_1414_mq_fw_auditor",
        "fw_enterprise_weblogic_7001_t3_wildfly_9990_tomcat_mgr_appserver_fw_auditor",
    ):
        assert name in MODULES


def test_fwv157_audit_scoring_and_markdown_reports():
    app = FastAPI()
    for mod, slug in (
        (FWV157A, "spamhaus-feodo-kev-edl-blocklist-fw-sec"),
        (FWV157B, "fluxcd-ghactions-oidc-gitops-fw-sec"),
        (FWV157C, "activemq61616-openwire-ibmmq1414-fw-sec"),
        (FWV157D, "weblogic7001-t3-wildfly9990-tomcat-mgr-fw-sec"),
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
