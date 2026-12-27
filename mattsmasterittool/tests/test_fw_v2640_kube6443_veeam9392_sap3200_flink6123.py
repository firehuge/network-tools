"""Tests for Firewall Suite FWV154A-FWV154D."""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    MODULES,
    fw_enterprise_k8s_apiserver_6443_webhook_9443_tiller_44134_cp_fw_auditor as FWV154A,
    fw_enterprise_veeam_9392_rubrik_commvault_immutable_backup_vault_fw_auditor as FWV154B,
    fw_enterprise_sap_netweaver_3200_3300_3600_saprouter_3299_erp_fw_auditor as FWV154C,
    fw_enterprise_flink_6123_debezium_8083_schema_registry_8081_stream_fw_auditor as FWV154D,
)


def test_fwv154_modules_registered_and_servicenow_last():
    assert MODULES[-1] == "servicenow"
    for name in (
        "fw_enterprise_k8s_apiserver_6443_webhook_9443_tiller_44134_cp_fw_auditor",
        "fw_enterprise_veeam_9392_rubrik_commvault_immutable_backup_vault_fw_auditor",
        "fw_enterprise_sap_netweaver_3200_3300_3600_saprouter_3299_erp_fw_auditor",
        "fw_enterprise_flink_6123_debezium_8083_schema_registry_8081_stream_fw_auditor",
    ):
        assert name in MODULES


def test_fwv154_audit_scoring_and_markdown_reports():
    app = FastAPI()
    for mod, slug in (
        (FWV154A, "k8s-apiserver6443-webhook9443-tiller44134-fw-sec"),
        (FWV154B, "veeam9392-rubrik-commvault-backup-vault-fw-sec"),
        (FWV154C, "sap-netweaver3200-rfc3300-saprouter3299-fw-sec"),
        (FWV154D, "flink6123-debezium8083-schemareg8081-fw-sec"),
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
