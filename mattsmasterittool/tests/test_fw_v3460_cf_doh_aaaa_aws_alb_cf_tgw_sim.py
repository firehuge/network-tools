"""Unit, live zero-key API, and live Moto AWS sandbox-emulator tests for Firewall wave v3460 (FWV231A-FWV231D)."""
from __future__ import annotations

import asyncio
import json

import pytest
import boto3
moto = pytest.importorskip('moto')
mock_aws = moto.mock_aws

from app.p4 import fw_enterprise_cf_doh_aaaa_ipv6_dualstack_fw_auditor as fw_a
from app.p4 import fw_enterprise_aws_alb_elbv2_tls_sandbox_sim_fw_auditor as fw_b
from app.p4 import fw_enterprise_aws_cloudfront_edge_waf_tls_sandbox_sim_fw_auditor as fw_c
from app.p4 import fw_enterprise_aws_tgw_peering_segmentation_sandbox_sim_fw_auditor as fw_d


def test_fwv231a_live_cf_doh_aaaa_cloudflare():
    live = fw_a.fetch_cf_doh_aaaa("cloudflare.com")
    assert live["domain"] == "cloudflare.com"
    assert live["dnssec_ad"] is True
    assert len(live["aaaa_records"]) >= 2

    res = fw_a._evaluate_aaaa({"domain": "cloudflare.com", "live_fetch": True})
    assert res["posture_grade"] == "A"
    assert res["private_ipv6_leaked"] is False
    assert res["finding_count"] == 0


def test_fwv231b_live_moto_aws_alb_elbv2_sandbox():
    with mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        vpc_id = ec2.create_vpc(CidrBlock="10.10.0.0/16")["Vpc"]["VpcId"]
        s1 = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.10.1.0/24", AvailabilityZone="us-east-1a")["Subnet"]["SubnetId"]
        s2 = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.10.2.0/24", AvailabilityZone="us-east-1b")["Subnet"]["SubnetId"]
        elbv2 = boto3.client("elbv2", region_name="us-east-1")
        lb = elbv2.create_load_balancer(Name="sandbox-alb", Subnets=[s1, s2], Type="application")["LoadBalancers"][0]
        tg = elbv2.create_target_group(Name="sandbox-tg", Protocol="HTTP", Port=80, VpcId=vpc_id)["TargetGroups"][0]
        elbv2.create_listener(
            LoadBalancerArn=lb["LoadBalancerArn"],
            Protocol="HTTP",
            Port=80,
            DefaultActions=[{"Type": "forward", "TargetGroupArn": tg["TargetGroupArn"]}],
        )
        res = fw_b._evaluate_aws_alb({"region": "us-east-1", "target_mode": "sandbox"}, client=elbv2)
        assert res["target_mode"] == "sandbox"
        assert res["alb_count"] == 1
        assert res["cleartext_http_listeners"] == 1
        assert res["finding_count"] >= 2


def test_fwv231c_live_moto_aws_cloudfront_sandbox():
    with mock_aws():
        cf = boto3.client("cloudfront", region_name="us-east-1")
        cf.create_distribution(
            DistributionConfig={
                "CallerReference": "sandbox-cf-1",
                "Comment": "sandbox edge test",
                "Enabled": True,
                "Origins": {
                    "Quantity": 1,
                    "Items": [{
                        "Id": "origin-1",
                        "DomainName": "origin.example.org",
                        "CustomOriginConfig": {
                            "HTTPPort": 80,
                            "HTTPSPort": 443,
                            "OriginProtocolPolicy": "https-only",
                        },
                    }],
                },
                "DefaultCacheBehavior": {
                    "TargetOriginId": "origin-1",
                    "ViewerProtocolPolicy": "allow-all",
                    "ForwardedValues": {"QueryString": False, "Cookies": {"Forward": "none"}},
                    "TrustedSigners": {"Enabled": False, "Quantity": 0},
                    "MinTTL": 0,
                },
            }
        )
        res = fw_c._evaluate_aws_cloudfront({"target_mode": "sandbox"}, client=cf)
        assert res["target_mode"] == "sandbox"
        assert res["distribution_count"] == 1
        assert res["allow_all_http_count"] == 1
        assert res["missing_waf_count"] == 1
        assert res["finding_count"] == 2


def test_fwv231d_live_moto_aws_tgw_peering_sandbox():
    with mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        ec2.create_transit_gateway(
            Description="sandbox-flat-tgw",
            Options={
                "AutoAcceptSharedAttachments": "enable",
                "DefaultRouteTableAssociation": "enable",
            },
        )
        v1 = ec2.create_vpc(CidrBlock="10.20.0.0/16")["Vpc"]["VpcId"]
        v2 = ec2.create_vpc(CidrBlock="10.21.0.0/16")["Vpc"]["VpcId"]
        ec2.create_vpc_peering_connection(VpcId=v1, PeerVpcId=v2)
        res = fw_d._evaluate_aws_tgw_peering({"region": "us-east-1", "target_mode": "sandbox"}, client=ec2)
        assert res["target_mode"] == "sandbox"
        assert res["tgw_count"] == 1
        assert res["auto_accept_tgw_count"] == 1
        assert res["default_rt_assoc_tgw_count"] == 1
        assert res["active_peering_count"] == 1
        assert res["finding_count"] == 3


def test_fw_v3460_api_routes_registered(monkeypatch):
    import sys
    import types
    import app.p4 as p4_pkg

    if "app.p4.apiq" in sys.modules:
        real_apiq = sys.modules["app.p4.apiq"]
        monkeypatch.setattr(real_apiq, "authenticate", lambda req, scope: {"sub": "tester", "scope": scope})
        monkeypatch.setattr(real_apiq, "allowed_orgs", lambda tok: [1])
    else:
        stub = types.SimpleNamespace(
            authenticate=lambda req, scope: {"sub": "tester", "scope": scope},
            allowed_orgs=lambda tok: [1],
        )
        monkeypatch.setitem(sys.modules, "app.p4.apiq", stub)
        monkeypatch.setattr(p4_pkg, "apiq", stub, raising=False)

    class _FakeReq:
        def __init__(self, body):
            self._body = body

        async def json(self):
            return self._body

    r1 = asyncio.run(fw_a.api_audit_cf_doh_aaaa(_FakeReq({
        "domain": "example.org",
        "dnssec_ad": True,
        "aaaa_records": ["2001:db8::1", "2001:db8::2"],
    })))
    assert json.loads(r1.body)["posture_grade"] == "A"

    r2 = asyncio.run(fw_b.api_audit_aws_alb(_FakeReq({"albs": []})))
    assert json.loads(r2.body)["finding_count"] == 1

    r3 = asyncio.run(fw_c.api_audit_aws_cloudfront(_FakeReq({"distributions": []})))
    assert json.loads(r3.body)["finding_count"] == 1

    r4 = asyncio.run(fw_d.api_audit_aws_tgw_peering(_FakeReq({"transit_gateways": [], "vpc_peering_connections": []})))
    assert json.loads(r4.body)["posture_grade"] == "A"
