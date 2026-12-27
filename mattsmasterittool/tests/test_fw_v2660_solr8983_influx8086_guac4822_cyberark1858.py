"""Tests for Firewall Suite FWV156A-FWV156D."""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    MODULES,
    fw_enterprise_solr_8983_qdrant_6333_milvus_19530_vector_search_fw_auditor as FWV156A,
    fw_enterprise_influxdb_8086_victoriametrics_8428_tsdb_telemetry_fw_auditor as FWV156B,
    fw_enterprise_guacamole_4822_horizon_8443_jump_vdi_gw_fw_auditor as FWV156C,
    fw_enterprise_cyberark_1858_delinea_vaultwarden_pam_vault_fw_auditor as FWV156D,
)


def test_fwv156_modules_registered_and_servicenow_last():
    assert MODULES[-1] == "servicenow"
    for name in (
        "fw_enterprise_solr_8983_qdrant_6333_milvus_19530_vector_search_fw_auditor",
        "fw_enterprise_influxdb_8086_victoriametrics_8428_tsdb_telemetry_fw_auditor",
        "fw_enterprise_guacamole_4822_horizon_8443_jump_vdi_gw_fw_auditor",
        "fw_enterprise_cyberark_1858_delinea_vaultwarden_pam_vault_fw_auditor",
    ):
        assert name in MODULES


def test_fwv156_audit_scoring_and_markdown_reports():
    app = FastAPI()
    for mod, slug in (
        (FWV156A, "solr8983-qdrant6333-milvus19530-vector-fw-sec"),
        (FWV156B, "influxdb8086-victoriametrics8428-tsdb-fw-sec"),
        (FWV156C, "guacamole4822-horizon8443-jump-vdi-fw-sec"),
        (FWV156D, "cyberark1858-delinea-vaultwarden-pam-vault-fw-sec"),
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
