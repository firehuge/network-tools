"""Tests for Firewall v3690 (FWV254A-FWV254D): CF DoH DNAME + Moto sandbox AWS KeyPair/AMI/VPC-CIDR."""
from __future__ import annotations

import asyncio
import sys
import types

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_aws_ec2_ami_public_share_sim as FWV254C,
    fw_enterprise_aws_ec2_keypair_ed25519_sim as FWV254B,
    fw_enterprise_aws_ec2_vpc_cidr_rfc1918_sim as FWV254D,
    fw_enterprise_cf_doh_dname_audit as FWV254A,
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


def test_fwv254a_cf_doh_dname_simulated_and_route(monkeypatch):
    _stub_apiq(monkeypatch)
    sample = {
        "Status": 0,
        "AD": False,
        "Answer": [{"name": "legacy.example.com.", "type": 39, "data": "external.example.net."}],
    }
    res = FWV254A.audit_cf_doh_dname(domain="legacy.example.com", sample_response=sample)
    assert res["dname_record_count"] == 1
    assert res["external_subtree_redirect"] is True
    assert res["severity"] == "HIGH"

    app = FastAPI()
    FWV254A.register(app)
    client = TestClient(app)
    r = client.post("/api/v1/network/cf-doh-dname/audit", json={"domain": "legacy.example.com", "sample_response": sample})
    assert r.status_code == 200
    assert r.json()["external_subtree_redirect"] is True


def test_fwv254b_aws_ec2_keypair_moto_sandbox(monkeypatch):
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    _stub_apiq(monkeypatch)

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        ec2.create_key_pair(KeyName="legacy-rsa", KeyType="rsa")
        ec2.create_key_pair(KeyName="modern-ed", KeyType="ed25519")
        res = FWV254B.audit_aws_ec2_keypair_ed25519(ec2_client=ec2, region="us-east-1")
        assert res["total_keypairs"] == 2
        assert res["legacy_rsa_keypairs"] == 1
        assert res["untagged_keypairs"] == 2
        assert res["severity"] == "HIGH"
        assert "sandbox" in res["verification_tier"]


def test_fwv254c_aws_ec2_ami_public_share_moto_sandbox(monkeypatch):
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    _stub_apiq(monkeypatch)

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        vol_id = ec2.create_volume(AvailabilityZone="us-east-1a", Size=8, Encrypted=False)["VolumeId"]
        snap_id = ec2.create_snapshot(VolumeId=vol_id)["SnapshotId"]
        ami_id = ec2.register_image(
            Name="sandbox-exposed-ami",
            RootDeviceName="/dev/xvda",
            BlockDeviceMappings=[{"DeviceName": "/dev/xvda", "Ebs": {"SnapshotId": snap_id, "VolumeSize": 8}}],
        )["ImageId"]
        ec2.modify_image_attribute(ImageId=ami_id, LaunchPermission={"Add": [{"Group": "all"}]})
        res = FWV254C.audit_aws_ec2_ami_public_share(ec2_client=ec2, region="us-east-1")
        assert res["public_amis"] == 1
        assert res["unencrypted_ebs_amis"] == 1
        assert ami_id in res["exposed_ami_ids"]
        assert res["severity"] == "HIGH"
        assert "sandbox" in res["verification_tier"]


def test_fwv254d_aws_ec2_vpc_cidr_moto_sandbox(monkeypatch):
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    _stub_apiq(monkeypatch)

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        ec2.create_vpc(CidrBlock="10.60.0.0/16")
        ec2.create_vpc(CidrBlock="10.60.0.0/16")
        res = FWV254D.audit_aws_ec2_vpc_cidr_rfc1918(ec2_client=ec2, region="us-east-1")
        assert res["overlapping_cidr_pairs"] >= 1
        assert res["severity"] == "HIGH"
        assert "sandbox" in res["verification_tier"]

    app = FastAPI()
    for mod in (FWV254B, FWV254C, FWV254D):
        mod.register(app)
    client = TestClient(app)
    assert client.post("/api/v1/network/aws-ec2-keypair-ed25519-sim/audit", json={}).status_code == 200
    assert client.post("/api/v1/network/aws-ec2-ami-public-share-sim/audit", json={}).status_code == 200
    assert client.post("/api/v1/network/aws-ec2-vpc-cidr-rfc1918-sim/audit", json={}).status_code == 200
    assert asyncio.run(_check_md(FWV254D.render_markdown(res))) is True


async def _check_md(md: str) -> bool:
    return "sandbox" in md
