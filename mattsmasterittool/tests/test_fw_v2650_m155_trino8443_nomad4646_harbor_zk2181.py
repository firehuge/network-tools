"""Tests for Milestone 155th Firewall Suite FWV155A-FWV155D."""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    MODULES,
    fw_enterprise_trino_8443_hive_9083_thrift_10000_lakehouse_fw_auditor as FWV155A,
    fw_enterprise_nomad_4646_boundary_9202_teleport_3025_pam_orch_fw_auditor as FWV155B,
    fw_enterprise_harbor_artifactory_nexus_8081_artifact_registry_fw_auditor as FWV155C,
    fw_enterprise_zookeeper_2181_nacos_8848_service_coordination_fw_auditor as FWV155D,
)


def test_fwv155_modules_registered_and_servicenow_last():
    assert MODULES[-1] == "servicenow"
    for name in (
        "fw_enterprise_trino_8443_hive_9083_thrift_10000_lakehouse_fw_auditor",
        "fw_enterprise_nomad_4646_boundary_9202_teleport_3025_pam_orch_fw_auditor",
        "fw_enterprise_harbor_artifactory_nexus_8081_artifact_registry_fw_auditor",
        "fw_enterprise_zookeeper_2181_nacos_8848_service_coordination_fw_auditor",
    ):
        assert name in MODULES


def test_fwv155_audit_scoring_and_markdown_reports():
    app = FastAPI()
    for mod, slug in (
        (FWV155A, "trino8443-hive9083-thrift10000-lakehouse-fw-sec"),
        (FWV155B, "nomad4646-boundary9202-teleport3025-pam-fw-sec"),
        (FWV155C, "harbor-artifactory-nexus8081-registry-fw-sec"),
        (FWV155D, "zookeeper2181-nacos8848-coordination-fw-sec"),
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
