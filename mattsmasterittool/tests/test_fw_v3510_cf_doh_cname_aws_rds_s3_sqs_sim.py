"""Tests for Firewall wave v3510 (FWV236A-FWV236D): Live CF DoH CNAME + Moto AWS RDS/S3/SQS."""
from __future__ import annotations

import asyncio
import json
import secrets
import sys
import types

import pytest
import boto3

moto = pytest.importorskip("moto")
mock_aws = moto.mock_aws

import app.p4 as p4_pkg
from app.p4 import (
    fw_enterprise_aws_rds_subnet_public_ssl_sandbox_sim_fw_auditor as fw236b,
    fw_enterprise_aws_s3_bucket_public_policy_tls_sandbox_sim_fw_auditor as fw236c,
    fw_enterprise_aws_sqs_sns_vpc_endpoint_policy_sandbox_sim_fw_auditor as fw236d,
    fw_enterprise_cf_doh_cname_dangling_takeover_fw_auditor as fw236a,
)


def _patch_apiq(monkeypatch):
    if "app.p4.apiq" in sys.modules:
        import app.p4.apiq as apiq_mod
        monkeypatch.setattr(apiq_mod, "authenticate", lambda req, scope: {"sub": "t"})
        monkeypatch.setattr(apiq_mod, "allowed_orgs", lambda tok: [1])
    else:
        stub = types.ModuleType("app.p4.apiq")
        stub.authenticate = lambda req, scope: {"sub": "t"}
        stub.allowed_orgs = lambda tok: [1]
        monkeypatch.setitem(sys.modules, "app.p4.apiq", stub)
        monkeypatch.setattr(p4_pkg, "apiq", stub, raising=False)


class _DummyReq:
    def __init__(self, data):
        self._data = data

    async def json(self):
        return self._data


def test_fw236a_cf_doh_cname_takeover_offline():
    good = fw236a.audit_cf_doh_cname_takeover({
        "hostname": "www.example.org",
        "doh_response": {"Status": 0, "Answer": [{"type": 5, "data": "cdn.example.org."}]},
    })
    assert good["risk_level"] == "pass"

    bad = fw236a.audit_cf_doh_cname_takeover({
        "hostname": "old.example.org",
        "doh_response": {"Status": 3, "Answer": [{"type": 5, "data": "legacy-app.azurewebsites.net."}]},
    })
    assert bad["risk_level"] == "critical"
    assert any(f["code"] == "CNAME-DANGLING-SUBDOMAIN-TAKEOVER" for f in bad["findings"])


def test_fw236b_aws_rds_perimeter_moto_sandbox():
    with mock_aws():
        rds = boto3.client("rds", region_name="us-east-1")
        rds.create_db_instance(
            DBInstanceIdentifier="mmit-prod-db",
            DBInstanceClass="db.t3.micro",
            Engine="postgres",
            MasterUsername="dbadmin",
            MasterUserPassword=secrets.token_hex(12),
            PubliclyAccessible=True,
            MultiAZ=False,
        )
        res = fw236b.audit_aws_rds_perimeter({"region": "us-east-1", "mode": "sandbox"}, rds_client=rds)
        assert res["db_count"] == 1
        assert res["risk_level"] == "critical"
        codes = {f["code"] for f in res["findings"]}
        assert {"RDS-PUBLICLY-ACCESSIBLE", "RDS-SINGLE-AZ-NO-HA", "RDS-STORAGE-UNENCRYPTED"} <= codes


def test_fw236c_aws_s3_perimeter_moto_sandbox():
    with mock_aws():
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="mmit-edge-bucket")
        s3.put_bucket_policy(Bucket="mmit-edge-bucket", Policy=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::mmit-edge-bucket/*"}],
        }))
        res = fw236c.audit_aws_s3_perimeter({"region": "us-east-1", "mode": "sandbox"}, s3_client=s3)
        assert res["bucket_count"] == 1
        assert res["risk_level"] == "critical"
        codes = {f["code"] for f in res["findings"]}
        assert {"S3-PUBLIC-ACCESS-BLOCK-INCOMPLETE", "S3-WILDCARD-PUBLIC-BUCKET-POLICY", "S3-TLS-SECURE-TRANSPORT-NOT-ENFORCED"} <= codes


def test_fw236d_aws_sqs_perimeter_moto_sandbox():
    with mock_aws():
        sqs = boto3.client("sqs", region_name="us-east-1")
        sqs.create_queue(QueueName="mmit-events", Attributes={
            "Policy": json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sqs:SendMessage", "Resource": "*"}],
            })
        })
        res = fw236d.audit_aws_sqs_perimeter({"region": "us-east-1", "mode": "sandbox"}, sqs_client=sqs)
        assert res["queue_count"] == 1
        assert res["risk_level"] == "critical"
        codes = {f["code"] for f in res["findings"]}
        assert {"SQS-WILDCARD-PUBLIC-QUEUE-POLICY", "SQS-TLS-SECURE-TRANSPORT-NOT-ENFORCED"} <= codes


def test_fw_v3510_api_routes_registered(monkeypatch):
    _patch_apiq(monkeypatch)
    r1 = asyncio.run(fw236a.api_cf_doh_cname_takeover_audit(_DummyReq({
        "hostname": "www.example.org",
        "doh_response": {"Status": 0, "Answer": [{"type": 5, "data": "edge.example.org."}]},
    })))
    assert r1["risk_level"] == "pass"

    r2 = asyncio.run(fw236b.api_aws_rds_perimeter_audit(_DummyReq({"db_instances": []})))
    assert r2["risk_level"] == "pass"

    r3 = asyncio.run(fw236c.api_aws_s3_perimeter_audit(_DummyReq({"buckets": []})))
    assert r3["risk_level"] == "pass"

    r4 = asyncio.run(fw236d.api_aws_sqs_perimeter_audit(_DummyReq({"queues": []})))
    assert r4["risk_level"] == "pass"
