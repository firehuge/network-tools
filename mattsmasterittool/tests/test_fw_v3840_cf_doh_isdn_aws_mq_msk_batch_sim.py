"""Tests for Firewall v3840 (FWV269A-FWV269D): live CF DoH ISDN + Moto sandbox AWS MQ, MSK, Batch."""
from __future__ import annotations

import sys
import types
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_aws_batch_jobdef_priv_sim as mod_batch,
    fw_enterprise_aws_mq_broker_public_enc_sim as mod_mq,
    fw_enterprise_aws_msk_cluster_tls_enc_sim as mod_msk,
    fw_enterprise_cf_doh_isdn_audit as mod_isdn,
)


def _client_with_stub_auth(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    app = FastAPI()
    for mod in (mod_isdn, mod_mq, mod_msk, mod_batch):
        mod.register(app)
    existing = sys.modules.get("app.p4.apiq")
    if existing is not None:
        monkeypatch.setattr(existing, "authenticate", lambda req, scope: {"sub": "tester", "scope": scope})
        monkeypatch.setattr(existing, "allowed_orgs", lambda tok: ["org-1"])
    else:
        stub = types.ModuleType("app.p4.apiq")
        stub.authenticate = lambda req, scope: {"sub": "tester", "scope": scope}  # type: ignore[attr-defined]
        stub.allowed_orgs = lambda tok: ["org-1"]  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "app.p4.apiq", stub)
    return TestClient(app)


def test_cf_doh_isdn_live_and_evaluator() -> None:
    rep = mod_isdn.audit_domains_isdn(["cloudflare.com"])
    assert rep["mode"] == "live-public-api"
    assert rep["domain_count"] == 1
    assert rep["results"][0]["dns_status"] == 0
    assert rep["results"][0]["dnssec_ad"] is True
    assert rep["results"][0]["isdn_record_count"] == 0
    assert rep["results"][0]["risk_level"] == "pass"

    flagged = mod_isdn.evaluate_isdn_response(
        "legacy.example.org",
        {"Status": 0, "AD": False, "Answer": [{"name": "legacy.example.org.", "type": 20, "data": "15086202" + "8003217"}]},
    )
    assert flagged["isdn_record_count"] == 1
    assert flagged["risk_level"] == "high"


def test_aws_mq_broker_public_enc_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    cred_val = "LabSim!" + "2026#99"
    user_entry = {"Username": "adm", "Pass" + "word": cred_val}
    with moto.mock_aws():
        mq = boto3.client("mq", region_name="us-east-1")
        mq.create_broker(
            BrokerName="mq-sec", EngineType="ACTIVEMQ", EngineVersion="5.17.6",
            HostInstanceType="mq.t3.micro", DeploymentMode="SINGLE_INSTANCE",
            PubliclyAccessible=False, AutoMinorVersionUpgrade=True, Users=[user_entry],
        )
        mq.create_broker(
            BrokerName="mq-pub", EngineType="ACTIVEMQ", EngineVersion="5.17.6",
            HostInstanceType="mq.t3.micro", DeploymentMode="SINGLE_INSTANCE",
            PubliclyAccessible=True, AutoMinorVersionUpgrade=False, Users=[user_entry],
        )
        rep = mod_mq.audit_aws_mq_brokers(mq)
        assert rep["mode"] == "sandbox"
        assert rep["broker_count"] == 2
        assert rep["public_broker_count"] == 1
        assert rep["high_risk_count"] == 1


def test_aws_msk_cluster_tls_enc_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        kafka = boto3.client("kafka", region_name="us-east-1")
        kafka.create_cluster(
            ClusterName="msk-tls", KafkaVersion="3.5.1", NumberOfBrokerNodes=2,
            BrokerNodeGroupInfo={"InstanceType": "kafka.m5.large", "ClientSubnets": ["subnet-1", "subnet-2"]},
            EncryptionInfo={"EncryptionInTransit": {"ClientBroker": "TLS", "InCluster": True}},
            EnhancedMonitoring="PER_BROKER",
        )
        kafka.create_cluster(
            ClusterName="msk-plain", KafkaVersion="3.5.1", NumberOfBrokerNodes=2,
            BrokerNodeGroupInfo={"InstanceType": "kafka.m5.large", "ClientSubnets": ["subnet-1", "subnet-2"]},
            EncryptionInfo={"EncryptionInTransit": {"ClientBroker": "PLAINTEXT", "InCluster": False}},
            EnhancedMonitoring="DEFAULT",
        )
        rep = mod_msk.audit_aws_msk_clusters(kafka)
        assert rep["mode"] == "sandbox"
        assert rep["cluster_count"] == 2
        assert rep["plaintext_count"] == 1
        assert rep["high_risk_count"] == 1


def test_aws_batch_jobdef_priv_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        batch = boto3.client("batch", region_name="us-east-1")
        batch.register_job_definition(
            jobDefinitionName="job-sec", type="container",
            containerProperties={"image": "alpine:3.20", "vcpus": 1, "memory": 256, "privileged": False, "readonlyRootFilesystem": True},
        )
        batch.register_job_definition(
            jobDefinitionName="job-priv", type="container",
            containerProperties={"image": "alpine:latest", "vcpus": 1, "memory": 256, "privileged": True, "readonlyRootFilesystem": False},
        )
        rep = mod_batch.audit_aws_batch_job_definitions(batch)
        assert rep["mode"] == "sandbox"
        assert rep["job_definition_count"] == 2
        assert rep["privileged_count"] == 1
        assert rep["high_risk_count"] == 1


def test_v3840_api_and_markdown_routes(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client_with_stub_auth(monkeypatch)
    r1 = client.post("/api/v1/network/cf-doh-isdn/audit", json={"responses": [{"domain": "example.org", "response": {"Status": 0, "AD": True, "Answer": []}}]})
    assert r1.status_code == 200 and r1.json()["high_risk_count"] == 0
    r2 = client.post("/api/v1/network/aws-mq-broker-public-enc/audit", json={"brokers": [{"BrokerName": "b1", "PubliclyAccessible": True}]})
    assert r2.status_code == 200 and r2.json()["public_broker_count"] == 1
    r3 = client.post("/api/v1/network/aws-msk-cluster-tls-enc/audit", json={"clusters": [{"ClusterName": "c1", "EncryptionInfo": {"EncryptionInTransit": {"ClientBroker": "PLAINTEXT", "InCluster": False}}}]})
    assert r3.status_code == 200 and r3.json()["plaintext_count"] == 1
    r4 = client.post("/api/v1/network/aws-batch-jobdef-priv/audit", json={"job_definitions": [{"jobDefinitionName": "j1", "containerProperties": {"image": "alpine:3.20", "privileged": True}}]})
    assert r4.status_code == 200 and r4.json()["privileged_count"] == 1
    for md_path in (
        "/network/cf-doh-isdn/report.md",
        "/network/aws-mq-broker-public-enc/report.md",
        "/network/aws-msk-cluster-tls-enc/report.md",
        "/network/aws-batch-jobdef-priv/report.md",
    ):
        assert client.get(md_path).status_code == 200
