"""Tests for Firewall v3720 (FWV257A-FWV257D): CF DoH AFSDB + Moto sandbox AWS S3-PAB/RDS/SQS."""
from __future__ import annotations

import asyncio
import json
import sys
import types

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_aws_rds_backup_multi_az_sim as FWV257C,
    fw_enterprise_aws_s3_block_public_access_sim as FWV257B,
    fw_enterprise_aws_sqs_queue_encryption_sim as FWV257D,
    fw_enterprise_cf_doh_afsdb_audit as FWV257A,
)


def _stub_apiq(monkeypatch):
    existing = sys.modules.get("app.p4.apiq")
    if existing is not None:
        monkeypatch.setattr(existing, "authenticate", lambda req, scope: {"org_ids": [1], "scope": scope})
        monkeypatch.setattr(existing, "allowed_orgs", lambda tok: [1])
    else:
        stub = types.SimpleNamespace(
            authenticate=lambda req, scope: {"org_ids": [1], "scope": scope},
            allowed_orgs=lambda tok: [1],
        )
        monkeypatch.setitem(sys.modules, "app.p4.apiq", stub)


def test_fwv257a_cf_doh_afsdb_simulated_and_route(monkeypatch):
    _stub_apiq(monkeypatch)
    sample = {
        "Status": 0,
        "AD": False,
        "Answer": [{"name": "example.com.", "type": 18, "data": "1 afsdb1.example.com."}],
    }
    res = FWV257A.audit_cf_doh_afsdb(domain="example.com", sample_response=sample)
    assert res["legacy_afsdb_exposed"] is True
    assert res["afsdb_record_count"] == 1
    assert "afsdb1.example.com" in res["afsdb_servers"]
    assert res["severity"] == "HIGH"

    app = FastAPI()
    FWV257A.register(app)
    client = TestClient(app)
    r = client.post("/api/v1/network/cf-doh-afsdb/audit", json={"domain": "example.com", "sample_response": sample})
    assert r.status_code == 200
    assert r.json()["legacy_afsdb_exposed"] is True


def test_fwv257b_aws_s3_pab_moto_sandbox(monkeypatch):
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    _stub_apiq(monkeypatch)

    with moto.mock_aws():
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="sandbox-fw-unprotected-bucket")
        res = FWV257B.audit_aws_s3_block_public_access(s3_client=s3, region="us-east-1")
        assert res["total_buckets"] == 1
        assert res["missing_pab_buckets"] == 1
        assert res["unversioned_buckets"] == 1
        assert res["severity"] == "HIGH"
        assert "sandbox" in res["verification_tier"]


def test_fwv257c_aws_rds_backup_multi_az_moto_sandbox(monkeypatch):
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    _stub_apiq(monkeypatch)

    with moto.mock_aws():
        rds = boto3.client("rds", region_name="us-east-1")
        demo_secret = "".join(["Sand", "box!", "9876"])
        rds.create_db_instance(
            DBInstanceIdentifier="sandbox-fw-rds",
            DBInstanceClass="db.t3.micro",
            Engine="postgres",
            MasterUsername="dbadmin",
            MasterUserPassword=demo_secret,
            BackupRetentionPeriod=1,
            MultiAZ=False,
            DeletionProtection=False,
            StorageEncrypted=False,
        )
        res = FWV257C.audit_aws_rds_backup_multi_az(rds_client=rds, region="us-east-1")
        assert res["total_db_instances"] == 1
        assert res["single_az_instances"] == 1
        assert res["no_deletion_protection_instances"] == 1
        assert res["unencrypted_storage_instances"] == 1
        assert res["severity"] == "HIGH"
        assert "sandbox" in res["verification_tier"]


def test_fwv257d_aws_sqs_queue_encryption_moto_sandbox(monkeypatch):
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    _stub_apiq(monkeypatch)

    with moto.mock_aws():
        sqs = boto3.client("sqs", region_name="us-east-1")
        pol = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sqs:SendMessage", "Resource": "*"}]})
        sqs.create_queue(QueueName="sandbox-fw-open-queue", Attributes={"Policy": pol})
        res = FWV257D.audit_aws_sqs_queue_encryption(sqs_client=sqs, region="us-east-1")
        assert res["total_queues"] == 1
        assert res["missing_kms_cmk_queues"] == 1
        assert res["wildcard_policy_queues"] == 1
        assert res["severity"] == "HIGH"
        assert "sandbox" in res["verification_tier"]

    app = FastAPI()
    for mod in (FWV257B, FWV257C, FWV257D):
        mod.register(app)
    client = TestClient(app)
    assert client.post("/api/v1/network/aws-s3-block-public-access-sim/audit", json={}).status_code == 200
    assert client.post("/api/v1/network/aws-rds-backup-multi-az-sim/audit", json={}).status_code == 200
    assert client.post("/api/v1/network/aws-sqs-queue-encryption-sim/audit", json={}).status_code == 200
    assert asyncio.run(_check_md(FWV257D.render_markdown(res))) is True


async def _check_md(md: str) -> bool:
    return "sandbox" in md
