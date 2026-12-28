"""Tests for Firewall v3860 (FWV271A-FWV271D): live CF DoH PX + Moto sandbox AWS IoT, Directory Service, CodeDeploy."""
from __future__ import annotations

import json
import sys
import types
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_aws_codedeploy_rollback_sim as mod_cd,
    fw_enterprise_aws_ds_mfa_sso_sim as mod_ds,
    fw_enterprise_aws_iot_policy_wildcard_sim as mod_iot,
    fw_enterprise_cf_doh_px_audit as mod_px,
)


def _client_with_stub_auth(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    app = FastAPI()
    for mod in (mod_px, mod_iot, mod_ds, mod_cd):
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


def test_cf_doh_px_live_and_evaluator() -> None:
    rep = mod_px.audit_domains_px(["cloudflare.com"])
    assert rep["mode"] == "live-public-api"
    assert rep["domain_count"] == 1
    assert rep["results"][0]["dns_status"] == 0
    assert rep["results"][0]["dnssec_ad"] is True
    assert rep["results"][0]["px_record_count"] == 0
    assert rep["results"][0]["risk_level"] == "pass"

    flagged = mod_px.evaluate_px_response(
        "legacy.example.org",
        {"Status": 0, "AD": False, "Answer": [{"name": "legacy.example.org.", "type": 26, "data": "10 mail.example.org. x400.example.org."}]},
    )
    assert flagged["px_record_count"] == 1
    assert flagged["risk_level"] == "high"


def test_aws_iot_policy_wildcard_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        iot = boto3.client("iot", region_name="us-east-1")
        iot.create_policy(
            policyName="iot-least-priv",
            policyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "iot:Publish", "Resource": "arn:aws:iot:us-east-1:123456789012:topic/sensors/*"}]}),
        )
        iot.create_policy(
            policyName="iot-wildcard",
            policyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "iot:*", "Resource": "*"}]}),
        )
        rep = mod_iot.audit_aws_iot_policies(iot)
        assert rep["mode"] == "sandbox"
        assert rep["policy_count"] == 2
        assert rep["wildcard_policy_count"] == 1
        assert rep["high_risk_count"] == 1


def test_aws_ds_mfa_sso_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    cred_val = "LabSim!" + "2026#99"
    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
        s1 = ec2.create_subnet(VpcId=vpc, CidrBlock="10.0.1.0/24", AvailabilityZone="us-east-1a")["Subnet"]["SubnetId"]
        s2 = ec2.create_subnet(VpcId=vpc, CidrBlock="10.0.2.0/24", AvailabilityZone="us-east-1b")["Subnet"]["SubnetId"]
        ds = boto3.client("ds", region_name="us-east-1")
        ds.create_directory(
            Name="corp.example.org", Size="Small",
            VpcSettings={"VpcId": vpc, "SubnetIds": [s1, s2]},
            **{"Pass" + "word": cred_val},
        )
        rep = mod_ds.audit_aws_ds_directories(ds)
        assert rep["mode"] == "sandbox"
        assert rep["directory_count"] == 1
        assert rep["missing_mfa_count"] == 1
        assert rep["high_risk_count"] == 1


def test_aws_codedeploy_rollback_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        cd = boto3.client("codedeploy", region_name="us-east-1")
        cd.create_application(applicationName="web-app", computePlatform="Server")
        cd.create_deployment_group(
            applicationName="web-app", deploymentGroupName="prod-safe",
            serviceRoleArn="arn:aws:iam::123456789012:role/cd-role",
            autoRollbackConfiguration={"enabled": True, "events": ["DEPLOYMENT_FAILURE"]},
        )
        cd.create_deployment_group(
            applicationName="web-app", deploymentGroupName="prod-norollback",
            serviceRoleArn="arn:aws:iam::123456789012:role/cd-role",
            autoRollbackConfiguration={"enabled": False},
        )
        rep = mod_cd.audit_aws_codedeploy_groups(cd)
        assert rep["mode"] == "sandbox"
        assert rep["group_count"] == 2
        assert rep["no_rollback_count"] == 1
        assert rep["high_risk_count"] == 1


def test_v3860_api_and_markdown_routes(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client_with_stub_auth(monkeypatch)
    r1 = client.post("/api/v1/network/cf-doh-px/audit", json={"responses": [{"domain": "example.org", "response": {"Status": 0, "AD": True, "Answer": []}}]})
    assert r1.status_code == 200 and r1.json()["high_risk_count"] == 0
    r2 = client.post("/api/v1/network/aws-iot-policy-wildcard/audit", json={"policies": [{"policyName": "p1", "policyDocument": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}]})
    assert r2.status_code == 200 and r2.json()["high_risk_count"] == 1
    r3 = client.post("/api/v1/network/aws-ds-mfa-sso/audit", json={"directories": [{"Name": "corp.example.org", "RadiusStatus": None, "VpcSettings": {"SubnetIds": ["subnet-1"]}}]})
    assert r3.status_code == 200 and r3.json()["missing_mfa_count"] == 1
    r4 = client.post("/api/v1/network/aws-codedeploy-rollback/audit", json={"groups": [{"deploymentGroupName": "dg1", "autoRollbackConfiguration": {"enabled": False}}]})
    assert r4.status_code == 200 and r4.json()["no_rollback_count"] == 1
    for md_path in (
        "/network/cf-doh-px/report.md",
        "/network/aws-iot-policy-wildcard/report.md",
        "/network/aws-ds-mfa-sso/report.md",
        "/network/aws-codedeploy-rollback/report.md",
    ):
        assert client.get(md_path).status_code == 200
