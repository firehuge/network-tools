"""Tests for Firewall v3680 (FWV253A-FWV253D): CF DoH NSEC + Moto sandbox AWS CGW/EBS/Subnet."""
from __future__ import annotations

import asyncio
import sys
import types

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_aws_ec2_cgw_bgp_auth_sim as FWV253B,
    fw_enterprise_aws_ec2_ebs_default_enc_sim as FWV253C,
    fw_enterprise_aws_ec2_subnet_auto_public_ip_sim as FWV253D,
    fw_enterprise_cf_doh_nsec_audit as FWV253A,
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


def test_fwv253a_cf_doh_nsec_simulated_and_route(monkeypatch):
    _stub_apiq(monkeypatch)
    sample = {
        "Status": 0,
        "AD": True,
        "Answer": [{"name": "example.com.", "type": 47, "data": "www.example.com. A NS SOA NSEC RRSIG"}],
    }
    res = FWV253A.audit_cf_doh_nsec(domain="example.com", sample_response=sample)
    assert res["zone_walking_exposed"] is True
    assert res["nsec_record_count"] == 1
    assert res["severity"] == "HIGH"
    assert "www.example.com" in res["next_domain_names"]

    app = FastAPI()
    FWV253A.register(app)
    client = TestClient(app)
    r = client.post("/api/v1/network/cf-doh-nsec/audit", json={"domain": "example.com", "sample_response": sample})
    assert r.status_code == 200
    assert r.json()["zone_walking_exposed"] is True


def test_fwv253b_aws_ec2_cgw_moto_sandbox(monkeypatch):
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    _stub_apiq(monkeypatch)

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        ec2.create_customer_gateway(BgpAsn=65001, PublicIp="198.51.100.10", Type="ipsec.1")
        ec2.create_customer_gateway(BgpAsn=64500, PublicIp="203.0.113.20", Type="ipsec.1")
        res = FWV253B.audit_aws_ec2_cgw_bgp_auth(ec2_client=ec2, region="us-east-1")
        assert res["total_cgws"] == 2
        assert res["psk_only_cgws"] == 2
        assert res["non_private_asn_cgws"] == 1
        assert res["severity"] == "HIGH"
        assert "sandbox" in res["verification_tier"]


def test_fwv253c_aws_ec2_ebs_default_enc_moto_sandbox(monkeypatch):
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    _stub_apiq(monkeypatch)

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        ec2.create_volume(AvailabilityZone="us-east-1a", Size=10, Encrypted=False)
        ec2.create_volume(AvailabilityZone="us-east-1a", Size=10, Encrypted=True)
        res = FWV253C.audit_aws_ec2_ebs_default_enc(ec2_client=ec2, region="us-east-1")
        assert res["ebs_encryption_by_default"] is False
        assert res["total_volumes"] == 2
        assert res["unencrypted_volumes"] == 1
        assert res["severity"] == "HIGH"
        assert "sandbox" in res["verification_tier"]


def test_fwv253d_aws_ec2_subnet_auto_public_ip_moto_sandbox(monkeypatch):
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    _stub_apiq(monkeypatch)

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        vpc_id = ec2.create_vpc(CidrBlock="10.20.0.0/16")["Vpc"]["VpcId"]
        sub_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.20.1.0/24")["Subnet"]["SubnetId"]
        ec2.modify_subnet_attribute(SubnetId=sub_id, MapPublicIpOnLaunch={"Value": True})
        res = FWV253D.audit_aws_ec2_subnet_auto_public_ip(ec2_client=ec2, region="us-east-1")
        assert res["auto_public_ipv4_subnets"] >= 1
        assert sub_id in res["exposed_subnet_ids"]
        assert res["severity"] == "HIGH"
        assert "sandbox" in res["verification_tier"]

    app = FastAPI()
    for mod in (FWV253B, FWV253C, FWV253D):
        mod.register(app)
    client = TestClient(app)
    assert client.post("/api/v1/network/aws-ec2-cgw-bgp-auth-sim/audit", json={}).status_code == 200
    assert client.post("/api/v1/network/aws-ec2-ebs-default-enc-sim/audit", json={}).status_code == 200
    assert client.post("/api/v1/network/aws-ec2-subnet-auto-public-ip-sim/audit", json={}).status_code == 200
    assert asyncio.run(_ping_md(FWV253D.render_markdown(res))) is True


async def _ping_md(md: str) -> bool:
    return "sandbox" in md
