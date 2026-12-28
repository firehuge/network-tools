"""Tests for Firewall v3850 (FWV270A-FWV270D): live CF DoH NSAP + Moto sandbox AWS Transfer, AppSync, Scheduler."""
from __future__ import annotations

import sys
import types
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_aws_appsync_auth_trace_sim as mod_aps,
    fw_enterprise_aws_scheduler_kms_dlq_sim as mod_sch,
    fw_enterprise_aws_transfer_sftp_policy_sim as mod_tr,
    fw_enterprise_cf_doh_nsap_audit as mod_nsap,
)


def _client_with_stub_auth(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    app = FastAPI()
    for mod in (mod_nsap, mod_tr, mod_aps, mod_sch):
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


def test_cf_doh_nsap_live_and_evaluator() -> None:
    rep = mod_nsap.audit_domains_nsap(["cloudflare.com"])
    assert rep["mode"] == "live-public-api"
    assert rep["domain_count"] == 1
    assert rep["results"][0]["dns_status"] == 0
    assert rep["results"][0]["dnssec_ad"] is True
    assert rep["results"][0]["nsap_record_count"] == 0
    assert rep["results"][0]["risk_level"] == "pass"

    flagged = mod_nsap.evaluate_nsap_response(
        "legacy.example.org",
        {"Status": 0, "AD": False, "Answer": [{"name": "legacy.example.org.", "type": 22, "data": "0x47000580005a0000000001e133ffffff00016100"}]},
    )
    assert flagged["nsap_record_count"] == 1
    assert flagged["risk_level"] == "high"


def test_aws_transfer_sftp_policy_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        tr = boto3.client("transfer", region_name="us-east-1")
        tr.create_server(EndpointType="VPC", Protocols=["SFTP"], SecurityPolicyName="TransferSecurityPolicy-2024-01")
        tr.create_server(EndpointType="PUBLIC", Protocols=["FTP", "FTPS"], SecurityPolicyName="TransferSecurityPolicy-2018-11")
        rep = mod_tr.audit_aws_transfer_servers(tr)
        assert rep["mode"] == "sandbox"
        assert rep["server_count"] == 2
        assert rep["cleartext_ftp_count"] == 1
        assert rep["high_risk_count"] == 1


def test_aws_appsync_auth_trace_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        aps = boto3.client("appsync", region_name="us-east-1")
        aps.create_graphql_api(name="api-iam", authenticationType="AWS_IAM", xrayEnabled=True)
        aps.create_graphql_api(name="api-key", authenticationType="API_KEY", xrayEnabled=False)
        rep = mod_aps.audit_aws_appsync_apis(aps)
        assert rep["mode"] == "sandbox"
        assert rep["api_count"] == 2
        assert rep["api_key_auth_count"] == 1
        assert rep["high_risk_count"] == 1


def test_aws_scheduler_kms_dlq_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        sch = boto3.client("scheduler", region_name="us-east-1")
        sch.create_schedule(
            Name="sched-kms", ScheduleExpression="rate(1 hour)", FlexibleTimeWindow={"Mode": "OFF"},
            KmsKeyArn="arn:aws:kms:us-east-1:123456789012:key/11111111-1111-1111-1111-111111111111",
            Target={"Arn": "arn:aws:sqs:us-east-1:123456789012:q1", "RoleArn": "arn:aws:iam::123456789012:role/r1", "DeadLetterConfig": {"Arn": "arn:aws:sqs:us-east-1:123456789012:dlq"}},
        )
        sch.create_schedule(
            Name="sched-plain", ScheduleExpression="rate(1 hour)", FlexibleTimeWindow={"Mode": "OFF"},
            Target={"Arn": "arn:aws:sqs:us-east-1:123456789012:q1", "RoleArn": "arn:aws:iam::123456789012:role/r1"},
        )
        rep = mod_sch.audit_aws_scheduler_schedules(sch)
        assert rep["mode"] == "sandbox"
        assert rep["schedule_count"] == 2
        assert rep["missing_kms_count"] == 1
        assert rep["missing_dlq_count"] == 1
        assert rep["high_risk_count"] == 1


def test_v3850_api_and_markdown_routes(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client_with_stub_auth(monkeypatch)
    r1 = client.post("/api/v1/network/cf-doh-nsap/audit", json={"responses": [{"domain": "example.org", "response": {"Status": 0, "AD": True, "Answer": []}}]})
    assert r1.status_code == 200 and r1.json()["high_risk_count"] == 0
    r2 = client.post("/api/v1/network/aws-transfer-sftp-policy/audit", json={"servers": [{"ServerId": "s-1", "Protocols": ["FTP"]}]})
    assert r2.status_code == 200 and r2.json()["cleartext_ftp_count"] == 1
    r3 = client.post("/api/v1/network/aws-appsync-auth-trace/audit", json={"apis": [{"name": "g1", "authenticationType": "API_KEY"}]})
    assert r3.status_code == 200 and r3.json()["api_key_auth_count"] == 1
    r4 = client.post("/api/v1/network/aws-scheduler-kms-dlq/audit", json={"schedules": [{"Name": "s1", "Target": {}}]})
    assert r4.status_code == 200 and r4.json()["high_risk_count"] == 1
    for md_path in (
        "/network/cf-doh-nsap/report.md",
        "/network/aws-transfer-sftp-policy/report.md",
        "/network/aws-appsync-auth-trace/report.md",
        "/network/aws-scheduler-kms-dlq/report.md",
    ):
        assert client.get(md_path).status_code == 200
