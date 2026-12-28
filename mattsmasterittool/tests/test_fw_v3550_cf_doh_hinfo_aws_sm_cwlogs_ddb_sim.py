"""Tests for Firewall v3550 (FWV240A-FWV240D):
- FWV240A: Live Cloudflare DoH HINFO (RFC 1035/8482) Exposure Auditor
- FWV240B: Moto sandbox AWS Secrets Manager Perimeter & Rotation Auditor
- FWV240C: Moto sandbox AWS CloudWatch Logs Encryption, Retention & Policy Auditor
- FWV240D: Moto sandbox AWS DynamoDB Encryption, PITR & Deletion-Protection Auditor
"""
from __future__ import annotations

import asyncio
import json
import sys
import types
from typing import Any

import pytest

from app.p4 import (
    fw_enterprise_aws_cwlogs_perimeter_sim as fw240c,
    fw_enterprise_aws_dynamodb_perimeter_sim as fw240d,
    fw_enterprise_aws_secretsmanager_perimeter_sim as fw240b,
    fw_enterprise_cf_doh_hinfo_exposure_audit as fw240a,
)


class _DummyReq:
    def __init__(self, body: dict[str, Any]) -> None:
        self._body = body

    async def json(self) -> dict[str, Any]:
        return self._body


def _stub_apiq(monkeypatch: pytest.MonkeyPatch) -> None:
    existing = sys.modules.get("app.p4.apiq")
    if existing is not None:
        monkeypatch.setattr(existing, "authenticate", lambda req, scope: {"sub": "tester", "scope": scope})
        monkeypatch.setattr(existing, "allowed_orgs", lambda tok: ["org-1"])
    else:
        monkeypatch.setitem(
            sys.modules,
            "app.p4.apiq",
            types.SimpleNamespace(
                authenticate=lambda req, scope: {"sub": "tester", "scope": scope},
                allowed_orgs=lambda tok: ["org-1"],
            ),
        )


def test_fw240a_hinfo_exposure_live_and_leak(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    # Deterministic leak detection
    leak = fw240a.evaluate_hinfo_exposure(
        "example.com",
        {"AD": False, "Answer": [{"type": 13, "data": '"X86_64" "Ubuntu Linux 22.04"'}]},
    )
    assert leak["severity"] == "high"
    assert leak["leaked_os_records"] == 1
    assert any(f["code"] == "HINFO_OS_HARDWARE_LEAK" for f in leak["findings"])
    assert "HINFO_OS_HARDWARE_LEAK" in fw240a.render_markdown(leak)

    # Clean RFC 8482 minimal response
    clean = fw240a.evaluate_hinfo_exposure(
        "example.org",
        {"AD": True, "Answer": [{"type": 13, "data": '"RFC8482" ""'}]},
    )
    assert clean["severity"] == "pass"
    assert clean["rfc8482_minimal"] is True

    # Route check
    resp = asyncio.run(
        fw240a.api_audit_cf_doh_hinfo(
            _DummyReq({"domain": "example.org", "doh_payload": {"AD": True, "Answer": []}})
        )
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"

    # Live Cloudflare DoH check (gracefully skipped only if offline)
    try:
        live = fw240a.fetch_cf_doh_hinfo("cloudflare.com", timeout=6.0)
        assert live["http_status"] == 200
        live_eval = fw240a.evaluate_hinfo_exposure("cloudflare.com", live["payload"])
        assert live_eval["leaked_os_records"] == 0
    except OSError:
        pytest.skip("Offline environment")


def test_fw240b_secretsmanager_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        sm = boto3.client("secretsmanager", region_name="us-east-1")
        created = sm.create_secret(Name="edge/api-cred", SecretString="placeholder-value")
        sm.put_resource_policy(
            SecretId=created["ARN"],
            ResourcePolicy=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "secretsmanager:GetSecretValue", "Resource": "*"}],
            }),
        )
        rep = fw240b.collect_secretsmanager_from_boto3(sm, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "critical"
        assert rep["unrotated_secrets"] == 1
        assert rep["non_cmk_secrets"] == 1
        assert rep["wildcard_policy_secrets"] == 1
        assert "SM_WILDCARD_PRINCIPAL" in fw240b.render_markdown(rep)

    resp = asyncio.run(
        fw240b.api_audit_sm_perimeter(
            _DummyReq({"region": "us-east-1", "secrets": [{"Name": "ok", "RotationEnabled": True, "KmsKeyId": "arn:aws:kms:us-east-1:111122223333:key/abc"}]})
        )
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"


def test_fw240c_cwlogs_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        logs = boto3.client("logs", region_name="us-east-1")
        logs.create_log_group(logGroupName="/aws/fw/edge-raw")
        logs.put_resource_policy(
            policyName="open-logs-pol",
            policyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "logs:PutLogEvents", "Resource": "*"}],
            }),
        )
        rep = fw240c.collect_cwlogs_from_boto3(logs, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "critical"
        assert rep["unencrypted_groups"] == 1
        assert rep["retention_gap_groups"] == 1
        assert rep["wildcard_policies"] == 1
        assert "CWLOGS_WILDCARD_RESOURCE_POLICY" in fw240c.render_markdown(rep)

    resp = asyncio.run(
        fw240c.api_audit_cwlogs_perimeter(
            _DummyReq({"region": "us-east-1", "log_groups": [{"logGroupName": "/aws/fw/ok", "kmsKeyId": "arn:aws:kms:us-east-1:111122223333:key/abc", "retentionInDays": 365}]})
        )
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"


def test_fw240d_dynamodb_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ddb = boto3.client("dynamodb", region_name="us-east-1")
        ddb.create_table(
            TableName="fw-session-state",
            KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        rep = fw240d.collect_dynamodb_from_boto3(ddb, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "high"
        assert rep["non_kms_tables"] == 1
        assert rep["pitr_disabled_tables"] == 1
        assert rep["unprotected_tables"] == 1
        assert "DDB_NO_KMS_SSE" in fw240d.render_markdown(rep)

    resp = asyncio.run(
        fw240d.api_audit_ddb_perimeter(
            _DummyReq({
                "region": "us-east-1",
                "tables": [{
                    "TableName": "fw-ok",
                    "SSEDescription": {"Status": "ENABLED", "SSEType": "KMS"},
                    "PointInTimeRecoveryStatus": "ENABLED",
                    "DeletionProtectionEnabled": True,
                }],
            })
        )
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"
