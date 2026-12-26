"""Tests for Firewall Suite FWV152A-FWV152D."""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    MODULES,
    fw_enterprise_cassandra_9042_clickhouse_8123_analytics_fw_auditor as FWV152A,
    fw_enterprise_cicd_jenkins_argocd_runner_egress_fw_auditor as FWV152B,
    fw_enterprise_aiml_ray_8265_jupyter_8888_spark_7077_mlflow_fw_auditor as FWV152C,
    fw_enterprise_vcenter_esxi_902_proxmox_8006_hypervisor_fw_auditor as FWV152D,
)


def test_fwv152_modules_registered_and_servicenow_last():
    assert MODULES[-1] == "servicenow"
    for name in (
        "fw_enterprise_cassandra_9042_clickhouse_8123_analytics_fw_auditor",
        "fw_enterprise_cicd_jenkins_argocd_runner_egress_fw_auditor",
        "fw_enterprise_aiml_ray_8265_jupyter_8888_spark_7077_mlflow_fw_auditor",
        "fw_enterprise_vcenter_esxi_902_proxmox_8006_hypervisor_fw_auditor",
    ):
        assert name in MODULES


def test_fwv152_audit_scoring_and_markdown_reports():
    app = FastAPI()
    for mod, slug in (
        (FWV152A, "cassandra9042-clickhouse8123-fw-sec"),
        (FWV152B, "cicd-jenkins-argocd-runner-fw-sec"),
        (FWV152C, "aiml-ray8265-jupyter8888-spark7077-fw-sec"),
        (FWV152D, "vcenter-esxi902-proxmox8006-fw-sec"),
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
