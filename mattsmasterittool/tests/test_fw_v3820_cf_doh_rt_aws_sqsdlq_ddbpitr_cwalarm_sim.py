"""Tests for Firewall v3820 (FWV267A-FWV267D): live CF DoH RT + Moto sandbox AWS SQS-DLQ/DynamoDB-PITR/CW-Alarm."""
from __future__ import annotations

import json
import sys
import types

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_aws_cloudwatch_alarm_actions_sim as mod_cwa,
    fw_enterprise_aws_dynamodb_pitr_ttl_sim as mod_ddb,
    fw_enterprise_aws_sqs_dlq_retention_sim as mod_sqs,
    fw_enterprise_cf_doh_rt_audit as mod_rt,
)


def _stub_apiq(monkeypatch: pytest.MonkeyPatch) -> None:
    existing = sys.modules.get("app.p4.apiq")
    if existing is not None:
        monkeypatch.setattr(existing, "authenticate", lambda req, scope: {"org_ids": [1], "scope": scope})
        monkeypatch.setattr(existing, "allowed_orgs", lambda tok: [1])
    else:
        monkeypatch.setitem(
            sys.modules,
            "app.p4.apiq",
            types.SimpleNamespace(
                authenticate=lambda req, scope: {"org_ids": [1], "scope": scope},
                allowed_orgs=lambda tok: [1],
            ),
        )


def test_cf_doh_rt_live_and_eval() -> None:
    live = mod_rt.audit_cf_doh_rt(["cloudflare.com"])
    assert live["domain_count"] == 1
    assert live["results"][0]["http_status"] == 200
    assert live["results"][0]["dns_status"] == 0
    assert live["results"][0]["dnssec_ad"] is True
    assert live["results"][0]["risk_level"] == "pass"

    legacy = mod_rt.evaluate_rt_response(
        "relay.example.org",
        200,
        {"Status": 0, "AD": True, "Answer": [{"type": 21, "data": "10 gw1.example.org."}]},
    )
    assert legacy["legacy_rt_count"] == 1
    assert legacy["risk_level"] == "medium"


def test_aws_sqs_dlq_retention_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        sqs = boto3.client("sqs", region_name="us-east-1")
        dlq_url = sqs.create_queue(QueueName="events-dlq")["QueueUrl"]
        dlq_arn = sqs.get_queue_attributes(QueueUrl=dlq_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
        sqs.create_queue(
            QueueName="events-main",
            Attributes={"RedrivePolicy": json.dumps({"deadLetterTargetArn": dlq_arn, "maxReceiveCount": 5})},
        )
        sqs.create_queue(QueueName="orders-primary")
        rep = mod_sqs.audit_aws_sqs_dlq_retention(sqs)
        assert rep["mode"] == "sandbox"
        assert rep["queue_count"] == 3
        assert rep["missing_dlq_count"] == 1
        assert rep["high_risk_count"] == 1


def test_aws_dynamodb_pitr_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ddb = boto3.client("dynamodb", region_name="us-east-1")
        ddb.create_table(
            TableName="unprotected-tbl",
            KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
            DeletionProtectionEnabled=False,
        )
        ddb.create_table(
            TableName="hardened-tbl",
            KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
            DeletionProtectionEnabled=True,
        )
        ddb.update_continuous_backups(TableName="hardened-tbl", PointInTimeRecoverySpecification={"PointInTimeRecoveryEnabled": True})
        rep = mod_ddb.audit_aws_dynamodb_pitr(ddb)
        assert rep["mode"] == "sandbox"
        assert rep["table_count"] == 2
        assert rep["pitr_disabled_count"] == 1
        assert rep["high_risk_count"] == 1


def test_aws_cw_alarm_actions_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        cw = boto3.client("cloudwatch", region_name="us-east-1")
        cw.put_metric_alarm(
            AlarmName="silent-alarm",
            MetricName="AuthFail",
            Namespace="CIS",
            Statistic="Sum",
            Period=300,
            EvaluationPeriods=1,
            Threshold=1.0,
            ComparisonOperator="GreaterThanOrEqualToThreshold",
            ActionsEnabled=False,
        )
        cw.put_metric_alarm(
            AlarmName="wired-alarm",
            MetricName="RootLogin",
            Namespace="CIS",
            Statistic="Sum",
            Period=300,
            EvaluationPeriods=1,
            Threshold=1.0,
            ComparisonOperator="GreaterThanOrEqualToThreshold",
            ActionsEnabled=True,
            AlarmActions=["arn:aws:sns:us-east-1:123456789012:sec-alerts"],
        )
        rep = mod_cwa.audit_aws_cw_alarm_actions(cw)
        assert rep["mode"] == "sandbox"
        assert rep["alarm_count"] == 2
        assert rep["silent_alarm_count"] == 1
        assert rep["high_risk_count"] == 1


def test_v3820_routes_and_exports(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    app = FastAPI()
    for mod in (mod_rt, mod_sqs, mod_ddb, mod_cwa):
        mod.register(app)
    client = TestClient(app)

    assert client.post("/api/v1/network/aws-sqs-dlq-retention/audit", json={"queues": []}).status_code == 200
    assert client.post("/api/v1/network/aws-dynamodb-pitr/audit", json={"tables": []}).status_code == 200
    assert client.post("/api/v1/network/aws-cw-alarm-actions/audit", json={"alarms": []}).status_code == 200
    for path in (
        "/network/cf-doh-rt/export.md",
        "/network/aws-sqs-dlq-retention/export.md",
        "/network/aws-dynamodb-pitr/export.md",
        "/network/aws-cw-alarm-actions/export.md",
    ):
        r = client.get(path)
        assert r.status_code == 200
        assert r.text.startswith("# ")
