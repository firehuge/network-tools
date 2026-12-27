"""Tests for Firewall Suite FWV153A-FWV153D."""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    MODULES,
    fw_enterprise_ad_tier0_dc_adws_9389_gc_3268_dfsr_5722_fw_auditor as FWV153A,
    fw_enterprise_temporal_7233_flower_5555_nifi_8443_workflow_fw_auditor as FWV153B,
    fw_enterprise_splunk_8089_9997_opensearch_9600_graylog_siem_fw_auditor as FWV153C,
    fw_enterprise_keycloak_adfs_dex_5556_idp_admin_console_fw_auditor as FWV153D,
)


def test_fwv153_modules_registered_and_servicenow_last():
    assert MODULES[-1] == "servicenow"
    for name in (
        "fw_enterprise_ad_tier0_dc_adws_9389_gc_3268_dfsr_5722_fw_auditor",
        "fw_enterprise_temporal_7233_flower_5555_nifi_8443_workflow_fw_auditor",
        "fw_enterprise_splunk_8089_9997_opensearch_9600_graylog_siem_fw_auditor",
        "fw_enterprise_keycloak_adfs_dex_5556_idp_admin_console_fw_auditor",
    ):
        assert name in MODULES


def test_fwv153_audit_scoring_and_markdown_reports():
    app = FastAPI()
    for mod, slug in (
        (FWV153A, "ad-tier0-adws9389-gc3268-dfsr5722-fw-sec"),
        (FWV153B, "temporal7233-flower5555-nifi8443-fw-sec"),
        (FWV153C, "splunk8089-opensearch9600-graylog-fw-sec"),
        (FWV153D, "keycloak-adfs-dex5556-idp-admin-fw-sec"),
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
