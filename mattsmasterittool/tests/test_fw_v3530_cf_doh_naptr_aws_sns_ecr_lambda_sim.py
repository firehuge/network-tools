"""Tests for Firewall v3530 (FWV238A-FWV238D): Live CF DoH NAPTR + Moto AWS SNS/ECR/Lambda sandbox."""

from __future__ import annotations

import io
import json
import sys
import types
import zipfile
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_cf_doh_naptr_sip_edge_fw_auditor as fw238a,
    fw_enterprise_aws_sns_topic_policy_tls_kms_sandbox_sim_fw_auditor as fw238b,
    fw_enterprise_aws_ecr_policy_immutability_sandbox_sim_fw_auditor as fw238c,
    fw_enterprise_aws_lambda_url_vpc_perimeter_sandbox_sim_fw_auditor as fw238d,
)


def _zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", "def handler(event, context): return {'ok': True}\n")
    return buf.getvalue()


def test_fwv238a_live_cf_doh_naptr_and_posture():
    live_res = fw238a.audit_cf_doh_naptr("sip2sip.info", live=True)
    assert live_res["source_mode"] == "live_public_api"
    assert live_res["domain"] == "sip2sip.info"

    good = fw238a.audit_cf_doh_naptr(
        "voice.example.com",
        doh_payload={
            "Status": 0,
            "AD": True,
            "Answer": [{"type": 35, "data": '10 100 "S" "SIPS+D2T" "" _sips._tcp.voice.example.com.'}],
        },
    )
    assert good["sips_tls_present"] is True
    assert good["cleartext_sip_count"] == 0
    assert good["posture_score"] == 100

    bad = fw238a.audit_cf_doh_naptr(
        "legacy.example.org",
        doh_payload={
            "Status": 0,
            "AD": False,
            "Answer": [{"type": 35, "data": '20 100 "S" "SIP+D2U" "" _sip._udp.legacy.example.org.'}],
        },
    )
    assert bad["cleartext_sip_count"] == 1
    assert bad["finding_count"] == 3
    assert bad["posture_score"] < 60


def test_fwv238b_moto_aws_sns_topic_policy_tls_kms_sandbox():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        sns = boto3.client("sns", region_name="us-east-1")
        arn = sns.create_topic(Name="alerts-exposed")["TopicArn"]
        bad_pol = json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Sid": "Open", "Effect": "Allow", "Principal": "*", "Action": "SNS:Publish", "Resource": arn}],
        })
        sns.set_topic_attributes(TopicArn=arn, AttributeName="Policy", AttributeValue=bad_pol)
        res = fw238b.audit_aws_sns_topic_policy_tls_kms(sns_client=sns, region="us-east-1")
        assert res["environment_tier"] == "sandbox"
        assert res["topic_count"] == 1
        assert res["unencrypted_count"] == 1
        assert res["wildcard_policy_count"] == 1
        assert res["tls_policy_missing_count"] == 1
        assert res["finding_count"] == 3


def test_fwv238c_moto_aws_ecr_policy_immutability_sandbox():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ecr = boto3.client("ecr", region_name="us-east-1")
        ecr.create_repository(
            repositoryName="edge-proxy",
            imageTagMutability="MUTABLE",
            imageScanningConfiguration={"scanOnPush": False},
        )
        bad_pol = json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Sid": "OpenPull", "Effect": "Allow", "Principal": "*", "Action": "ecr:GetDownloadUrlForLayer"}],
        })
        ecr.set_repository_policy(repositoryName="edge-proxy", policyText=bad_pol)
        res = fw238c.audit_aws_ecr_policy_immutability(ecr_client=ecr, region="us-east-1")
        assert res["environment_tier"] == "sandbox"
        assert res["repository_count"] == 1
        assert res["mutable_tag_count"] == 1
        assert res["scan_disabled_count"] == 1
        assert res["wildcard_policy_count"] == 1
        assert res["finding_count"] == 3


def test_fwv238d_moto_aws_lambda_url_vpc_perimeter_sandbox():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        iam = boto3.client("iam", region_name="us-east-1")
        role_arn = iam.create_role(
            RoleName="lambda-exec-role",
            AssumeRolePolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}],
            }),
        )["Role"]["Arn"]
        lam = boto3.client("lambda", region_name="us-east-1")
        lam.create_function(
            FunctionName="edge-webhook",
            Runtime="python3.12",
            Role=role_arn,
            Handler="index.handler",
            Code={"ZipFile": _zip_bytes()},
        )
        lam.create_function_url_config(
            FunctionName="edge-webhook",
            AuthType="NONE",
            Cors={"AllowOrigins": ["*"]},
        )
        res = fw238d.audit_aws_lambda_url_vpc_perimeter(lambda_client=lam, region="us-east-1")
        assert res["environment_tier"] == "sandbox"
        assert res["function_count"] == 1
        assert res["public_url_no_auth_count"] == 1
        assert res["cors_wildcard_count"] == 1
        assert res["no_vpc_count"] == 1
        assert res["finding_count"] == 3


def test_fwv238_api_routes_order_independent(monkeypatch):
    existing = sys.modules.get("app.p4.apiq")
    if existing is not None:
        monkeypatch.setattr(existing, "authenticate", lambda req, scope: {"sub": "test", "org_id": 1})
        monkeypatch.setattr(existing, "allowed_orgs", lambda tok: [1])
    else:
        stub = types.SimpleNamespace(
            authenticate=lambda req, scope: {"sub": "test", "org_id": 1},
            allowed_orgs=lambda tok: [1],
        )
        monkeypatch.setitem(sys.modules, "app.p4.apiq", stub)

    app = FastAPI()
    for mod in (fw238a, fw238b, fw238c, fw238d):
        mod.register(app)
    client = TestClient(app)

    r1 = client.post(
        "/api/v1/network/cf-doh-naptr-sip-edge/audit",
        json={"domain": "voice.example.com", "doh_payload": {"Status": 0, "AD": True, "Answer": [{"type": 35, "data": '10 100 "S" "SIPS+D2T" "" _sips._tcp.voice.example.com.'}]}},
    )
    assert r1.status_code == 200 and r1.json()["grade"] == "A"

    r2 = client.post("/api/v1/network/aws-sns-topic-policy-tls-kms-sandbox/audit", json={"region": "us-east-1", "snapshot": {"Topics": []}})
    assert r2.status_code == 200 and r2.json()["environment_tier"] == "sandbox"

    r3 = client.post("/api/v1/network/aws-ecr-policy-immutability-sandbox/audit", json={"region": "us-east-1", "snapshot": {"Repositories": []}})
    assert r3.status_code == 200 and r3.json()["environment_tier"] == "sandbox"

    r4 = client.post("/api/v1/network/aws-lambda-url-vpc-perimeter-sandbox/audit", json={"region": "us-east-1", "snapshot": {"Functions": []}})
    assert r4.status_code == 200 and r4.json()["environment_tier"] == "sandbox"
