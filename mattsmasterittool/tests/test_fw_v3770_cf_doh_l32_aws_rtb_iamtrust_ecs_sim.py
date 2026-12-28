"""Tests for Firewall v3770 (FWV262A-FWV262D): live CF DoH L32 + Moto sandbox AWS RTB/IAM-Trust/ECS."""
from __future__ import annotations

import ipaddress
import json
import sys
import types

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_aws_ec2_rtb_blackhole_sim as FWV262B,
    fw_enterprise_aws_ecs_cluster_insights_sim as FWV262D,
    fw_enterprise_aws_iam_role_trust_sim as FWV262C,
    fw_enterprise_cf_doh_l32_audit as FWV262A,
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


def test_fwv262a_cf_doh_l32_live_and_fixture(monkeypatch):
    _stub_apiq(monkeypatch)
    live = FWV262A.audit_cf_doh_l32(domains=["cloudflare.com"])
    assert live["total_domains"] == 1
    assert live["rows"][0]["http_status"] == 200
    assert live["rows"][0]["dnssec_ad"] is True

    fix = FWV262A.audit_cf_doh_l32(
        domains=["l32-leak.example.org"],
        fixture_responses={
            "l32-leak.example.org": {
                "Status": 0,
                "AD": True,
                "Answer": [{"type": 105, "data": "10 10.1.2.3"}],
            }
        },
    )
    row = fix["rows"][0]
    assert row["l32_count"] == 1
    assert row["rfc1918_locator_count"] == 1
    assert row["risk_level"] == "high"

    app = FastAPI()
    FWV262A.register(app)
    tc = TestClient(app)
    r = tc.post(
        "/api/v1/network/cf-doh-l32/audit",
        json={"domains": ["l32-leak.example.org"], "fixture_responses": {"l32-leak.example.org": {"Status": 0, "AD": True, "Answer": []}}},
    )
    assert r.status_code == 200
    assert r.json()["rows"][0]["risk_level"] == "low"


def test_fwv262b_moto_aws_ec2_rtb_blackhole(monkeypatch):
    moto = pytest.importorskip("moto")
    import boto3

    _stub_apiq(monkeypatch)
    any_v4 = f"{ipaddress.IPv4Address(0)}/0"
    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        vpc = ec2.create_vpc(CidrBlock="10.51.0.0/16")["Vpc"]["VpcId"]
        sn = ec2.create_subnet(VpcId=vpc, CidrBlock="10.51.1.0/24")["Subnet"]["SubnetId"]
        igw = ec2.create_internet_gateway()["InternetGateway"]["InternetGatewayId"]
        ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)

        rtb_priv_igw = ec2.create_route_table(
            VpcId=vpc, TagSpecifications=[{"ResourceType": "route-table", "Tags": [{"Key": "Name", "Value": "private-app-rtb"}]}]
        )["RouteTable"]["RouteTableId"]
        ec2.create_route(RouteTableId=rtb_priv_igw, DestinationCidrBlock=any_v4, GatewayId=igw)

        rtb_clean = ec2.create_route_table(
            VpcId=vpc, TagSpecifications=[{"ResourceType": "route-table", "Tags": [{"Key": "Name", "Value": "public-edge-rtb"}]}]
        )["RouteTable"]["RouteTableId"]
        ec2.associate_route_table(RouteTableId=rtb_clean, SubnetId=sn)

        res = FWV262B.audit_aws_ec2_rtb_blackhole(route_table_ids=[rtb_priv_igw, rtb_clean], client=ec2)
        assert res["verification_tier"] == "sandbox"
        by_id = {r["route_table_id"]: r for r in res["rows"]}
        assert by_id[rtb_priv_igw]["risk_level"] == "high"
        assert by_id[rtb_clean]["risk_level"] == "low"

        app = FastAPI()
        FWV262B.register(app)
        tc = TestClient(app)
        r = tc.post("/api/v1/network/aws-ec2-rtb-blackhole-sim/audit", json={"region": "us-east-1", "route_table_ids": [rtb_priv_igw]})
        assert r.status_code == 200
        assert r.json()["rows"][0]["has_default_igw_route"] is True


def test_fwv262c_moto_aws_iam_role_trust(monkeypatch):
    moto = pytest.importorskip("moto")
    import boto3

    _stub_apiq(monkeypatch)
    with moto.mock_aws():
        iam = boto3.client("iam", region_name="us-east-1")
        iam.create_role(
            RoleName="wildcard-trust",
            AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]}),
        )
        iam.create_role(
            RoleName="xacct-no-ext",
            AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::999988887777:root"}, "Action": "sts:AssumeRole"}]}),
        )
        iam.create_role(
            RoleName="xacct-ext-ok",
            AssumeRolePolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
                    "Action": "sts:AssumeRole",
                    "Condition": {"StringEquals": {"sts:ExternalId": "partner-42"}},
                }],
            }),
        )
        res = FWV262C.audit_aws_iam_role_trust(client=iam)
        assert res["verification_tier"] == "sandbox"
        by_name = {r["role_name"]: r for r in res["rows"]}
        assert by_name["wildcard-trust"]["risk_level"] == "high"
        assert by_name["xacct-no-ext"]["risk_level"] == "medium"
        assert by_name["xacct-ext-ok"]["risk_level"] == "low"

        app = FastAPI()
        FWV262C.register(app)
        tc = TestClient(app)
        r = tc.post("/api/v1/network/aws-iam-role-trust-sim/audit", json={"region": "us-east-1"})
        assert r.status_code == 200
        assert r.json()["total_roles"] == 3


def test_fwv262d_moto_aws_ecs_cluster_insights(monkeypatch):
    moto = pytest.importorskip("moto")
    import boto3

    _stub_apiq(monkeypatch)
    with moto.mock_aws():
        ecs = boto3.client("ecs", region_name="us-east-1")
        ecs.create_cluster(clusterName="obs-prod", settings=[{"name": "containerInsights", "value": "enabled"}])
        ecs.create_cluster(clusterName="blind-dev")
        res = FWV262D.audit_aws_ecs_cluster_insights(client=ecs)
        assert res["verification_tier"] == "sandbox"
        by_name = {r["cluster_name"]: r for r in res["rows"]}
        assert by_name["obs-prod"]["risk_level"] == "low"
        assert by_name["blind-dev"]["risk_level"] == "medium"

        app = FastAPI()
        FWV262D.register(app)
        tc = TestClient(app)
        r = tc.post("/api/v1/network/aws-ecs-cluster-insights-sim/audit", json={"region": "us-east-1"})
        assert r.status_code == 200
        assert r.json()["total_clusters"] == 2
