"""Tests for Firewall Suite FWV151A-FWV151D."""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    MODULES,
    fw_enterprise_kafka_9092_rabbitmq_5672_nats_4222_broker_fw_auditor as FWV151A,
    fw_enterprise_prometheus_9090_grafana_3000_otlp_4317_obs_fw_auditor as FWV151B,
    fw_enterprise_postgres_5432_mysql_3306_rdbms_tls_fw_auditor as FWV151C,
    fw_enterprise_vault_8200_consul_8500_secrets_mesh_fw_auditor as FWV151D,
)


def test_fwv151_modules_registered_and_servicenow_last():
    assert MODULES[-1] == "servicenow"
    for name in (
        "fw_enterprise_kafka_9092_rabbitmq_5672_nats_4222_broker_fw_auditor",
        "fw_enterprise_prometheus_9090_grafana_3000_otlp_4317_obs_fw_auditor",
        "fw_enterprise_postgres_5432_mysql_3306_rdbms_tls_fw_auditor",
        "fw_enterprise_vault_8200_consul_8500_secrets_mesh_fw_auditor",
    ):
        assert name in MODULES


def test_fwv151_audit_scoring_and_markdown_reports():
    app = FastAPI()
    for mod, slug in (
        (FWV151A, "kafka9092-rabbitmq5672-nats4222-fw-sec"),
        (FWV151B, "prom9090-grafana3000-otlp4317-fw-sec"),
        (FWV151C, "postgres5432-mysql3306-rdbms-fw-sec"),
        (FWV151D, "vault8200-consul8500-secrets-fw-sec"),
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
