"""Tests for Firewall v3980 (FWV282A-FWV282D): live CF DoH A6 + Moto sandbox AWS Route 53 Resolver DNSSEC, EventBridge Pipes logging, EMR Serverless VPC."""
from __future__ import annotations

import sys
import types
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_aws_emrserverless_vpc_sim as mod_emr,
    fw_enterprise_aws_pipes_logging_sim as mod_pipes,
    fw_enterprise_aws_route53resolver_dnssec_sim as mod_r53,
    fw_enterprise_cf_doh_a6_audit as mod_a6,
)


def _client_with_stub_auth(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    app = FastAPI()
    for mod in (mod_a6, mod_r53, mod_pipes, mod_emr):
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


def test_cf_doh_a6_live_and_evaluator() -> None:
    rep = mod_a6.audit_domains_a6(["cloudflare.com"])
    assert rep["mode"] == "live-public-api"
    assert rep["domain_count"] == 1
    assert rep["results"][0]["dns_status"] == 0
    assert rep["results"][0]["dnssec_ad"] is True
    assert rep["results"][0]["a6_record_count"] == 0
    assert rep["results"][0]["risk_level"] == "pass"

    flagged = mod_a6.evaluate_a6_response(
        "legacy.example.org",
        {"Status": 0, "AD": False, "Answer": [{"name": "legacy.example.org.", "type": 38, "data": "a6"}]},
    )
    assert flagged["a6_record_count"] == 1
    assert flagged["risk_level"] == "high"


def test_aws_route53resolver_dnssec_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        resolver = boto3.client("route53resolver", region_name="us-east-1")
        v_on = ec2.create_vpc(CidrBlock="10.0.1.0/24")["Vpc"]["VpcId"]
        v_off = ec2.create_vpc(CidrBlock="10.1.1.0/24")["Vpc"]["VpcId"]
        resolver.update_resolver_dnssec_config(ResourceId=v_on, Validation="ENABLE")
        resolver.update_resolver_dnssec_config(ResourceId=v_off, Validation="DISABLE")
        rep = mod_r53.audit_aws_route53resolver_dnssec(resolver)
        assert rep["mode"] == "sandbox"
        assert rep["config_count"] == 2
        assert rep["dnssec_disabled_count"] == 1
        by_vpc = {r["resource_id"]: r for r in rep["results"]}
        assert by_vpc[v_on]["dnssec_validation_enabled"] is True
        assert by_vpc[v_on]["risk_level"] == "pass"
        assert by_vpc[v_off]["validation_status"] == "DISABLED"
        assert by_vpc[v_off]["risk_level"] == "medium"


def test_aws_pipes_logging_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        pipes = boto3.client("pipes", region_name="us-east-1")
        base = {
            "Source": "arn:aws:sqs:us-east-1:123456789012:src",
            "Target": "arn:aws:sqs:us-east-1:123456789012:dst",
            "RoleArn": "arn:aws:iam::123456789012:role/pipes",
        }
        pipes.create_pipe(Name="pipe-off", LogConfiguration={"Level": "OFF"}, **base)
        pipes.create_pipe(Name="pipe-nolog", **base)
        pipes.create_pipe(
            Name="pipe-info",
            LogConfiguration={
                "Level": "INFO",
                "CloudwatchLogsLogDestination": {"LogGroupArn": "arn:aws:logs:us-east-1:123456789012:log-group:pipes"},
            },
            **base,
        )
        rep = mod_pipes.audit_aws_pipes_logging(pipes)
        assert rep["mode"] == "sandbox"
        assert rep["pipe_count"] == 3
        assert rep["logging_disabled_count"] == 2
        by_name = {r["pipe_name"]: r for r in rep["results"]}
        assert by_name["pipe-off"]["log_level"] == "OFF"
        assert by_name["pipe-nolog"]["log_level"] == "unset"
        assert by_name["pipe-info"]["logging_enabled"] is True
        assert by_name["pipe-info"]["risk_level"] == "pass"


def test_aws_emrserverless_vpc_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        emr = boto3.client("emr-serverless", region_name="us-east-1")
        emr.create_application(
            name="app-vpc",
            releaseLabel="emr-6.9.0",
            type="SPARK",
            networkConfiguration={"subnetIds": ["subnet-example"], "securityGroupIds": ["sg-example"]},
        )
        emr.create_application(name="app-novpc", releaseLabel="emr-6.9.0", type="SPARK")
        rep = mod_emr.audit_aws_emrserverless_vpc(emr)
        assert rep["mode"] == "sandbox"
        assert rep["application_count"] == 2
        assert rep["no_vpc_count"] == 1
        by_name = {r["application_name"]: r for r in rep["results"]}
        assert by_name["app-vpc"]["vpc_configured"] is True
        assert by_name["app-vpc"]["subnet_count"] == 1
        assert by_name["app-vpc"]["risk_level"] == "pass"
        assert by_name["app-novpc"]["risk_level"] == "medium"


def test_v3980_api_and_markdown_routes(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client_with_stub_auth(monkeypatch)
    r1 = client.post("/api/v1/network/cf-doh-a6/audit", json={"responses": [{"domain": "example.org", "response": {"Status": 0, "AD": True, "Answer": []}}]})
    assert r1.status_code == 200 and r1.json()["high_risk_count"] == 0
    r2 = client.post("/api/v1/network/aws-route53resolver-dnssec/audit", json={"configs": [{"ResourceId": "vpc-example", "ValidationStatus": "DISABLED"}]})
    assert r2.status_code == 200 and r2.json()["dnssec_disabled_count"] == 1
    r3 = client.post("/api/v1/network/aws-pipes-logging/audit", json={"pipes": [{"Name": "pipe-off", "LogConfiguration": {"Level": "OFF"}}]})
    assert r3.status_code == 200 and r3.json()["logging_disabled_count"] == 1
    r4 = client.post("/api/v1/network/aws-emrserverless-vpc/audit", json={"applications": [{"name": "app-novpc"}]})
    assert r4.status_code == 200 and r4.json()["no_vpc_count"] == 1
    for md_path in (
        "/network/cf-doh-a6/report.md",
        "/network/aws-route53resolver-dnssec/report.md",
        "/network/aws-pipes-logging/report.md",
        "/network/aws-emrserverless-vpc/report.md",
    ):
        assert client.get(md_path).status_code == 200
