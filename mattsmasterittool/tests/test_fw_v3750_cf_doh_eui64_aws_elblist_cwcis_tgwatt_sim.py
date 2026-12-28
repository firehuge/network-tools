"""Tests for Firewall v3750 (FWV260A-FWV260D): live CF DoH EUI64 + Moto sandbox AWS ELBv2/CW/TGW."""
from __future__ import annotations

import sys
import types

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_aws_cloudwatch_cis_alarms_sim as FWV260C,
    fw_enterprise_aws_ec2_tgw_attachment_sim as FWV260D,
    fw_enterprise_aws_elbv2_listener_tls_sim as FWV260B,
    fw_enterprise_cf_doh_eui64_audit as FWV260A,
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


def test_fwv260a_cf_doh_eui64_live_and_fixture(monkeypatch):
    _stub_apiq(monkeypatch)
    live = FWV260A.audit_cf_doh_eui64(domains=["cloudflare.com"])
    assert live["total_domains"] == 1
    assert live["rows"][0]["http_status"] == 200
    assert live["rows"][0]["dnssec_ad"] is True

    fix = FWV260A.audit_cf_doh_eui64(
        domains=["eui64-leak.example.org"],
        fixture_responses={
            "eui64-leak.example.org": {
                "Status": 0,
                "AD": True,
                "Answer": [{"type": 109, "data": "00-11-22-ff-fe-33-44-55"}],
            }
        },
    )
    row = fix["rows"][0]
    assert row["eui64_count"] == 1
    assert row["global_oui_count"] == 1
    assert row["risk_level"] == "high"

    app = FastAPI()
    FWV260A.register(app)
    tc = TestClient(app)
    r = tc.post(
        "/api/v1/network/cf-doh-eui64/audit",
        json={"domains": ["eui64-leak.example.org"], "fixture_responses": {"eui64-leak.example.org": {"Status": 0, "AD": True, "Answer": []}}},
    )
    assert r.status_code == 200
    assert r.json()["rows"][0]["risk_level"] == "low"


def test_fwv260b_moto_aws_elbv2_listener_tls(monkeypatch):
    moto = pytest.importorskip("moto")
    import boto3

    _stub_apiq(monkeypatch)
    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        vpc = ec2.create_vpc(CidrBlock="10.31.0.0/16")["Vpc"]["VpcId"]
        sn1 = ec2.create_subnet(VpcId=vpc, CidrBlock="10.31.1.0/24", AvailabilityZone="us-east-1a")["Subnet"]["SubnetId"]
        sn2 = ec2.create_subnet(VpcId=vpc, CidrBlock="10.31.2.0/24", AvailabilityZone="us-east-1b")["Subnet"]["SubnetId"]
        elbv2 = boto3.client("elbv2", region_name="us-east-1")
        tg = elbv2.create_target_group(Name="app-tg", Protocol="HTTP", Port=80, VpcId=vpc)["TargetGroups"][0]["TargetGroupArn"]

        lb_plain = elbv2.create_load_balancer(Name="plain-alb", Subnets=[sn1, sn2], Scheme="internet-facing", Type="application")["LoadBalancers"][0]["LoadBalancerArn"]
        elbv2.create_listener(LoadBalancerArn=lb_plain, Protocol="HTTP", Port=80, DefaultActions=[{"Type": "forward", "TargetGroupArn": tg}])

        lb_redir = elbv2.create_load_balancer(Name="redir-alb", Subnets=[sn1, sn2], Scheme="internet-facing", Type="application")["LoadBalancers"][0]["LoadBalancerArn"]
        elbv2.create_listener(
            LoadBalancerArn=lb_redir,
            Protocol="HTTP",
            Port=80,
            DefaultActions=[{"Type": "redirect", "RedirectConfig": {"Protocol": "HTTPS", "Port": "443", "StatusCode": "HTTP_301"}}],
        )

        res = FWV260B.audit_aws_elbv2_listener_tls(client=elbv2)
        assert res["verification_tier"] == "sandbox"
        assert res["total_load_balancers"] == 2
        by_name = {r["load_balancer_name"]: r for r in res["rows"]}
        assert by_name["plain-alb"]["risk_level"] == "high"
        assert by_name["redir-alb"]["risk_level"] == "low"

        app = FastAPI()
        FWV260B.register(app)
        tc = TestClient(app)
        r = tc.post("/api/v1/network/aws-elbv2-listener-tls-sim/audit", json={"region": "us-east-1"})
        assert r.status_code == 200
        assert r.json()["total_load_balancers"] == 2


def test_fwv260c_moto_aws_cloudwatch_cis_alarms(monkeypatch):
    moto = pytest.importorskip("moto")
    import boto3

    _stub_apiq(monkeypatch)
    with moto.mock_aws():
        cw = boto3.client("cloudwatch", region_name="us-east-1")
        empty = FWV260C.audit_aws_cloudwatch_cis_alarms(client=cw)
        assert empty["rows"][0]["risk_level"] == "high"

        cw.put_metric_alarm(
            AlarmName="cis-nacl-sg-changes",
            MetricName="NetworkAclEventCount",
            Namespace="CISBenchmark",
            Statistic="Sum",
            Period=300,
            EvaluationPeriods=1,
            Threshold=1.0,
            ComparisonOperator="GreaterThanOrEqualToThreshold",
            ActionsEnabled=True,
            AlarmActions=["arn:aws:sns:us-east-1:123456789012:secops-alerts"],
        )
        ok = FWV260C.audit_aws_cloudwatch_cis_alarms(client=cw)
        assert ok["rows"][0]["cis_network_alarm_count"] == 1
        assert ok["rows"][0]["risk_level"] == "low"

        app = FastAPI()
        FWV260C.register(app)
        tc = TestClient(app)
        r = tc.post("/api/v1/network/aws-cloudwatch-cis-alarms-sim/audit", json={"region": "us-east-1"})
        assert r.status_code == 200
        assert r.json()["rows"][0]["total_alarms"] == 1


def test_fwv260d_moto_aws_ec2_tgw_attachments(monkeypatch):
    moto = pytest.importorskip("moto")
    import boto3

    _stub_apiq(monkeypatch)
    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        vpc = ec2.create_vpc(CidrBlock="10.32.0.0/16")["Vpc"]["VpcId"]
        sn1 = ec2.create_subnet(VpcId=vpc, CidrBlock="10.32.1.0/24", AvailabilityZone="us-east-1a")["Subnet"]["SubnetId"]
        sn2 = ec2.create_subnet(VpcId=vpc, CidrBlock="10.32.2.0/24", AvailabilityZone="us-east-1b")["Subnet"]["SubnetId"]
        tgw = ec2.create_transit_gateway(Description="core-tgw")["TransitGateway"]["TransitGatewayId"]
        att1 = ec2.create_transit_gateway_vpc_attachment(
            TransitGatewayId=tgw, VpcId=vpc, SubnetIds=[sn1],
            Options={"DnsSupport": "enable", "ApplianceModeSupport": "disable"},
        )["TransitGatewayVpcAttachment"]["TransitGatewayAttachmentId"]
        vpc2 = ec2.create_vpc(CidrBlock="10.33.0.0/16")["Vpc"]["VpcId"]
        sn2a = ec2.create_subnet(VpcId=vpc2, CidrBlock="10.33.1.0/24", AvailabilityZone="us-east-1a")["Subnet"]["SubnetId"]
        sn2b = ec2.create_subnet(VpcId=vpc2, CidrBlock="10.33.2.0/24", AvailabilityZone="us-east-1b")["Subnet"]["SubnetId"]
        att2 = ec2.create_transit_gateway_vpc_attachment(
            TransitGatewayId=tgw, VpcId=vpc2, SubnetIds=[sn2a, sn2b],
            Options={"DnsSupport": "enable", "ApplianceModeSupport": "enable"},
        )["TransitGatewayVpcAttachment"]["TransitGatewayAttachmentId"]

        res = FWV260D.audit_aws_ec2_tgw_attachments(client=ec2)
        assert res["verification_tier"] == "sandbox"
        assert res["total_attachments"] == 2
        by_id = {r["attachment_id"]: r for r in res["rows"]}
        assert by_id[att1]["risk_level"] == "high"
        assert by_id[att2]["risk_level"] == "low"

        app = FastAPI()
        FWV260D.register(app)
        tc = TestClient(app)
        r = tc.post("/api/v1/network/aws-ec2-tgw-attachment-sim/audit", json={"region": "us-east-1"})
        assert r.status_code == 200
        assert r.json()["total_attachments"] == 2
