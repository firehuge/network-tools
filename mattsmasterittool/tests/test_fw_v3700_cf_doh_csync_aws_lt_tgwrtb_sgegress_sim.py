"""Tests for Firewall v3700 (FWV255A-FWV255D): CF DoH CSYNC + Moto sandbox AWS LT/TGW-RTB/SG-Egress."""
from __future__ import annotations

import asyncio
import sys
import types

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_aws_ec2_launch_tpl_imdsv2_sim as FWV255B,
    fw_enterprise_aws_ec2_sg_egress_unrestricted_sim as FWV255D,
    fw_enterprise_aws_ec2_tgw_route_table_sim as FWV255C,
    fw_enterprise_cf_doh_csync_audit as FWV255A,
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


def test_fwv255a_cf_doh_csync_simulated_and_route(monkeypatch):
    _stub_apiq(monkeypatch)
    sample = {
        "Status": 0,
        "AD": False,
        "Answer": [{"name": "example.com.", "type": 62, "data": "2026122801 1 A NS AAAA"}],
    }
    res = FWV255A.audit_cf_doh_csync(domain="example.com", sample_response=sample)
    assert res["csync_record_count"] == 1
    assert res["immediate_sync_enabled"] is True
    assert res["soaminimum_enforced"] is False
    assert res["severity"] == "HIGH"

    app = FastAPI()
    FWV255A.register(app)
    client = TestClient(app)
    r = client.post("/api/v1/network/cf-doh-csync/audit", json={"domain": "example.com", "sample_response": sample})
    assert r.status_code == 200
    assert r.json()["csync_record_count"] == 1


def test_fwv255b_aws_ec2_launch_tpl_moto_sandbox(monkeypatch):
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    _stub_apiq(monkeypatch)

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        ec2.create_launch_template(
            LaunchTemplateName="sandbox-lt-insecure",
            LaunchTemplateData={
                "ImageId": "ami-12345678",
                "InstanceType": "t3.micro",
                "MetadataOptions": {"HttpTokens": "optional", "HttpPutResponseHopLimit": 2},
                "NetworkInterfaces": [{"DeviceIndex": 0, "AssociatePublicIpAddress": True}],
            },
        )
        res = FWV255B.audit_aws_ec2_launch_tpl_imdsv2(ec2_client=ec2, region="us-east-1")
        assert res["total_templates"] == 1
        assert res["imdsv1_allowed_templates"] == 1
        assert res["hop_limit_gt1_templates"] == 1
        assert res["public_ip_nic_templates"] == 1
        assert res["severity"] == "HIGH"
        assert "sandbox" in res["verification_tier"]


def test_fwv255c_aws_ec2_tgw_route_table_moto_sandbox(monkeypatch):
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    _stub_apiq(monkeypatch)

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        tgw_id = ec2.create_transit_gateway(Description="sandbox-tgw")["TransitGateway"]["TransitGatewayId"]
        rtb_id = ec2.create_transit_gateway_route_table(TransitGatewayId=tgw_id)["TransitGatewayRouteTable"]["TransitGatewayRouteTableId"]
        ec2.create_transit_gateway_route(DestinationCidrBlock="10.99.0.0/16", TransitGatewayRouteTableId=rtb_id, Blackhole=True)
        res = FWV255C.audit_aws_ec2_tgw_route_table(ec2_client=ec2, region="us-east-1")
        assert res["total_tgw_route_tables"] >= 2
        assert res["blackhole_routes_count"] >= 1
        assert "sandbox" in res["verification_tier"]


def test_fwv255d_aws_ec2_sg_egress_moto_sandbox(monkeypatch):
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    _stub_apiq(monkeypatch)

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        res = FWV255D.audit_aws_ec2_sg_egress_unrestricted(ec2_client=ec2, region="us-east-1")
        assert res["unrestricted_ipv4_egress_sgs"] >= 1
        assert res["severity"] == "HIGH"
        assert "sandbox" in res["verification_tier"]

    app = FastAPI()
    for mod in (FWV255B, FWV255C, FWV255D):
        mod.register(app)
    client = TestClient(app)
    assert client.post("/api/v1/network/aws-ec2-launch-tpl-imdsv2-sim/audit", json={}).status_code == 200
    assert client.post("/api/v1/network/aws-ec2-tgw-route-table-sim/audit", json={}).status_code == 200
    assert client.post("/api/v1/network/aws-ec2-sg-egress-unrestricted-sim/audit", json={}).status_code == 200
    assert asyncio.run(_check_md(FWV255D.render_markdown(res))) is True


async def _check_md(md: str) -> bool:
    return "sandbox" in md
