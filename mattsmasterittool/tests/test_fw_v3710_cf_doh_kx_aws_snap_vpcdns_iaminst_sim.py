"""Tests for Firewall v3710 (FWV256A-FWV256D): CF DoH KX + Moto sandbox AWS Snap/VPC-DNS/IAM-Instance."""
from __future__ import annotations

import asyncio
import sys
import types

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_aws_ec2_iam_instance_profile_sim as FWV256D,
    fw_enterprise_aws_ec2_snapshot_public_share_sim as FWV256B,
    fw_enterprise_aws_ec2_vpc_dns_attrs_sim as FWV256C,
    fw_enterprise_cf_doh_kx_audit as FWV256A,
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


def test_fwv256a_cf_doh_kx_simulated_and_route(monkeypatch):
    _stub_apiq(monkeypatch)
    sample = {
        "Status": 0,
        "AD": False,
        "Answer": [{"name": "example.com.", "type": 36, "data": "10 kx1.example.com."}],
    }
    res = FWV256A.audit_cf_doh_kx(domain="example.com", sample_response=sample)
    assert res["legacy_kx_exposed"] is True
    assert res["kx_record_count"] == 1
    assert "kx1.example.com" in res["kx_exchangers"]
    assert res["severity"] == "HIGH"

    app = FastAPI()
    FWV256A.register(app)
    client = TestClient(app)
    r = client.post("/api/v1/network/cf-doh-kx/audit", json={"domain": "example.com", "sample_response": sample})
    assert r.status_code == 200
    assert r.json()["legacy_kx_exposed"] is True


def test_fwv256b_aws_ec2_snapshot_public_share_moto_sandbox(monkeypatch):
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    _stub_apiq(monkeypatch)

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        vol_id = ec2.create_volume(AvailabilityZone="us-east-1a", Size=8, Encrypted=False)["VolumeId"]
        snap_id = ec2.create_snapshot(VolumeId=vol_id)["SnapshotId"]
        ec2.modify_snapshot_attribute(SnapshotId=snap_id, Attribute="createVolumePermission", OperationType="add", GroupNames=["all"])
        res = FWV256B.audit_aws_ec2_snapshot_public_share(ec2_client=ec2, region="us-east-1", snapshot_ids=[snap_id])
        assert res["public_snapshots"] == 1
        assert res["unencrypted_snapshots"] == 1
        assert snap_id in res["exposed_snapshot_ids"]
        assert res["severity"] == "HIGH"
        assert "sandbox" in res["verification_tier"]


def test_fwv256c_aws_ec2_vpc_dns_attrs_moto_sandbox(monkeypatch):
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    _stub_apiq(monkeypatch)

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        vid = ec2.create_vpc(CidrBlock="10.75.0.0/16")["Vpc"]["VpcId"]
        res = FWV256C.audit_aws_ec2_vpc_dns_attrs(ec2_client=ec2, region="us-east-1")
        assert res["dns_hostnames_disabled_vpcs"] >= 1
        assert vid in res["affected_vpc_ids"]
        assert "sandbox" in res["verification_tier"]


def test_fwv256d_aws_ec2_iam_instance_profile_moto_sandbox(monkeypatch):
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    _stub_apiq(monkeypatch)

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        ec2.run_instances(ImageId="ami-12345678", MinCount=1, MaxCount=1, InstanceType="t3.micro")
        res = FWV256D.audit_aws_ec2_iam_instance_profile(ec2_client=ec2, region="us-east-1")
        assert res["total_instances"] == 1
        assert res["missing_iam_profile_instances"] == 1
        assert res["imdsv1_enabled_instances"] == 1
        assert res["severity"] == "HIGH"
        assert "sandbox" in res["verification_tier"]

    app = FastAPI()
    for mod in (FWV256B, FWV256C, FWV256D):
        mod.register(app)
    client = TestClient(app)
    assert client.post("/api/v1/network/aws-ec2-snapshot-public-share-sim/audit", json={}).status_code == 200
    assert client.post("/api/v1/network/aws-ec2-vpc-dns-attrs-sim/audit", json={}).status_code == 200
    assert client.post("/api/v1/network/aws-ec2-iam-instance-profile-sim/audit", json={}).status_code == 200
    assert asyncio.run(_check_md(FWV256D.render_markdown(res))) is True


async def _check_md(md: str) -> bool:
    return "sandbox" in md
