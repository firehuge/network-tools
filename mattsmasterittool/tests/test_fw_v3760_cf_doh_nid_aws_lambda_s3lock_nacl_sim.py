"""Tests for Firewall v3760 (FWV261A-FWV261D): live CF DoH NID + Moto sandbox AWS Lambda/S3-Lock/NACL."""
from __future__ import annotations

import io
import ipaddress
import json
import sys
import types
import zipfile

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_aws_ec2_nacl_ingress_sim as FWV261D,
    fw_enterprise_aws_lambda_runtime_policy_sim as FWV261B,
    fw_enterprise_aws_s3_object_lock_sim as FWV261C,
    fw_enterprise_cf_doh_nid_audit as FWV261A,
)


def _stub_apiq(monkeypatch):
    existing = sys.modules.get("app.p4.apiq")
    if existing is not None:
        monkeypatch.setattr(existing, "authenticate", lambda req, scope: {"sub": "test", "scope": scope})
        monkeypatch.setattr(existing, "allowed_orgs", lambda tok: ["org-1"])
    else:
        monkeypatch.setitem(
            sys.modules,
            "app.p4.apiq",
            types.SimpleNamespace(
                authenticate=lambda req, scope: {"sub": "test", "scope": scope},
                allowed_orgs=lambda tok: ["org-1"],
            ),
        )


def test_fwv261a_cf_doh_nid_live_and_fixture(monkeypatch):
    _stub_apiq(monkeypatch)
    live = FWV261A.audit_cf_doh_nid(domains=["cloudflare.com"])
    assert live["total_domains"] == 1
    assert live["rows"][0]["http_status"] == 200
    assert live["rows"][0]["dnssec_ad"] is True

    fix = FWV261A.audit_cf_doh_nid(
        domains=["ilnp-node.example.org"],
        fixture_responses={
            "ilnp-node.example.org": {
                "Status": 0,
                "AD": True,
                "Answer": [{"type": 104, "data": "10 0014:4fff:ff20:ee64"}],
            }
        },
    )
    row = fix["rows"][0]
    assert row["nid_count"] == 1
    assert row["global_scope_nid_count"] == 1
    assert row["risk_level"] == "high"

    app = FastAPI()
    FWV261A.register(app)
    tc = TestClient(app)
    r = tc.post(
        "/api/v1/network/cf-doh-nid/audit",
        json={"domains": ["ilnp-node.example.org"], "fixture_responses": {"ilnp-node.example.org": {"Status": 0, "AD": True, "Answer": []}}},
    )
    assert r.status_code == 200
    assert r.json()["rows"][0]["risk_level"] == "low"


def test_fwv261b_moto_aws_lambda_runtime_policy(monkeypatch):
    moto = pytest.importorskip("moto")
    import boto3

    _stub_apiq(monkeypatch)
    with moto.mock_aws():
        iam = boto3.client("iam", region_name="us-east-1")
        role = iam.create_role(
            RoleName="fw-lam-role",
            AssumeRolePolicyDocument=json.dumps(
                {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
            ),
        )["Role"]["Arn"]
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("index.py", "def handler(e, c): return 200\n")
        zbytes = buf.getvalue()
        lam = boto3.client("lambda", region_name="us-east-1")
        lam.create_function(FunctionName="eol-open-fn", Runtime="python3.8", Role=role, Handler="index.handler", Code={"ZipFile": zbytes})
        lam.add_permission(FunctionName="eol-open-fn", StatementId="pub-invoke", Action="lambda:InvokeFunction", Principal="*")
        lam.create_function(
            FunctionName="clean-fn",
            Runtime="python3.12",
            Role=role,
            Handler="index.handler",
            Code={"ZipFile": zbytes},
            TracingConfig={"Mode": "Active"},
        )

        res = FWV261B.audit_aws_lambda_runtime_policy(client=lam)
        assert res["verification_tier"] == "sandbox"
        assert res["total_functions"] == 2
        by_name = {r["function_name"]: r for r in res["rows"]}
        assert by_name["eol-open-fn"]["risk_level"] == "high"
        assert by_name["eol-open-fn"]["wildcard_policy"] is True
        assert by_name["clean-fn"]["risk_level"] == "low"

        app = FastAPI()
        FWV261B.register(app)
        tc = TestClient(app)
        r = tc.post("/api/v1/network/aws-lambda-runtime-policy-sim/audit", json={"region": "us-east-1"})
        assert r.status_code == 200
        assert r.json()["total_functions"] == 2


def test_fwv261c_moto_aws_s3_object_lock(monkeypatch):
    moto = pytest.importorskip("moto")
    import boto3

    _stub_apiq(monkeypatch)
    with moto.mock_aws():
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="mutable-logs-bkt")
        s3.create_bucket(Bucket="worm-audit-bkt", ObjectLockEnabledForBucket=True)
        s3.put_object_lock_configuration(
            Bucket="worm-audit-bkt",
            ObjectLockConfiguration={"ObjectLockEnabled": "Enabled", "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 365}}},
        )
        res = FWV261C.audit_aws_s3_object_lock(bucket_names=["mutable-logs-bkt", "worm-audit-bkt"], client=s3)
        assert res["verification_tier"] == "sandbox"
        by_bkt = {r["bucket"]: r for r in res["rows"]}
        assert by_bkt["mutable-logs-bkt"]["risk_level"] == "high"
        assert by_bkt["worm-audit-bkt"]["risk_level"] == "low"
        assert by_bkt["worm-audit-bkt"]["retention_mode"] == "COMPLIANCE"

        app = FastAPI()
        FWV261C.register(app)
        tc = TestClient(app)
        r = tc.post("/api/v1/network/aws-s3-object-lock-sim/audit", json={"region": "us-east-1", "bucket_names": ["worm-audit-bkt"]})
        assert r.status_code == 200
        assert r.json()["rows"][0]["retention_days"] == 365


def test_fwv261d_moto_aws_ec2_nacl_ingress(monkeypatch):
    moto = pytest.importorskip("moto")
    import boto3

    _stub_apiq(monkeypatch)
    any_v4 = f"{ipaddress.IPv4Address(0)}/0"
    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        vpc = ec2.create_vpc(CidrBlock="10.41.0.0/16")["Vpc"]["VpcId"]
        nacl_open = ec2.create_network_acl(VpcId=vpc)["NetworkAcl"]["NetworkAclId"]
        ec2.create_network_acl_entry(NetworkAclId=nacl_open, RuleNumber=100, Protocol="-1", RuleAction="allow", Egress=False, CidrBlock=any_v4)
        nacl_tight = ec2.create_network_acl(VpcId=vpc)["NetworkAcl"]["NetworkAclId"]
        ec2.create_network_acl_entry(
            NetworkAclId=nacl_tight,
            RuleNumber=100,
            Protocol="6",
            RuleAction="allow",
            Egress=False,
            CidrBlock=any_v4,
            PortRange={"From": 443, "To": 443},
        )
        res = FWV261D.audit_aws_ec2_nacl_ingress(nacl_ids=[nacl_open, nacl_tight], client=ec2)
        assert res["verification_tier"] == "sandbox"
        by_id = {r["network_acl_id"]: r for r in res["rows"]}
        assert by_id[nacl_open]["risk_level"] == "high"
        assert by_id[nacl_tight]["risk_level"] == "low"

        app = FastAPI()
        FWV261D.register(app)
        tc = TestClient(app)
        r = tc.post("/api/v1/network/aws-ec2-nacl-ingress-sim/audit", json={"region": "us-east-1", "nacl_ids": [nacl_open]})
        assert r.status_code == 200
        assert r.json()["rows"][0]["unrestricted_ingress_rules"] == 1
