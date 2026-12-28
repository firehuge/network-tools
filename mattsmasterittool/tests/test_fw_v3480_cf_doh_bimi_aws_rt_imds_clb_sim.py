"""Tests for Firewall wave v3480 (FWV233A-FWV233D): Live CF DoH BIMI + Moto AWS RT/IMDSv2/CLB."""
from __future__ import annotations

import asyncio
import sys
import types

import pytest
import boto3

moto = pytest.importorskip("moto")
mock_aws = moto.mock_aws

import app.p4 as p4_pkg
from app.p4 import (
    fw_enterprise_aws_ec2_imdsv2_public_ip_eni_sandbox_sim_fw_auditor as fw233c,
    fw_enterprise_aws_elb_classic_tls_cipher_sandbox_sim_fw_auditor as fw233d,
    fw_enterprise_aws_route_table_igw_nat_egress_sandbox_sim_fw_auditor as fw233b,
    fw_enterprise_cf_doh_bimi_vmc_mail_trust_fw_auditor as fw233a,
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


def test_fw233a_cf_doh_bimi_vmc_offline():
    good = fw233a.audit_cf_doh_bimi_vmc({
        "domain": "example.org",
        "doh_response": {
            "Status": 0,
            "Answer": [{"type": 16, "data": '"v=BIMI1; l=https://example.org/logo.svg; a=https://example.org/vmc.pem"'}],
        },
    })
    assert good["risk_level"] == "pass"
    assert good["has_logo_https"] is True
    assert good["has_vmc_https"] is True

    bad = fw233a.audit_cf_doh_bimi_vmc({
        "domain": "example.net",
        "doh_response": {
            "Status": 0,
            "Answer": [{"type": 16, "data": '"v=BIMI1; l=http://example.net/logo.svg"'}],
        },
    })
    assert bad["risk_level"] == "high"
    codes = {f["code"] for f in bad["findings"]}
    assert "BIMI-LOGO-INSECURE-SCHEME" in codes
    assert "BIMI-VMC-AUTHORITY-MISSING" in codes


def test_fw233b_aws_route_table_moto_sandbox():
    with mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        vpc = ec2.create_vpc(CidrBlock="10.30.0.0/16")["Vpc"]["VpcId"]
        igw = ec2.create_internet_gateway()["InternetGateway"]["InternetGatewayId"]
        ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
        main_rt = ec2.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": [vpc]}])["RouteTables"][0]["RouteTableId"]
        ec2.create_route(RouteTableId=main_rt, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
        res = fw233b.audit_aws_route_tables({"region": "us-east-1", "mode": "sandbox"}, ec2_client=ec2)
        assert res["route_table_count"] >= 1
        assert any(f["code"] == "RT-MAIN-TABLE-DIRECT-IGW" for f in res["findings"])


def test_fw233c_aws_ec2_imdsv2_moto_sandbox():
    with mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        vpc = ec2.create_vpc(CidrBlock="10.31.0.0/16")["Vpc"]["VpcId"]
        sub = ec2.create_subnet(VpcId=vpc, CidrBlock="10.31.1.0/24")["Subnet"]["SubnetId"]
        ec2.run_instances(ImageId="ami-12345678", MinCount=1, MaxCount=1, InstanceType="t3.micro", SubnetId=sub)
        res = fw233c.audit_aws_ec2_imdsv2_eni({"region": "us-east-1", "mode": "sandbox"}, ec2_client=ec2)
        assert res["instance_count"] == 1
        assert any(f["code"] == "EC2-IMDSV1-ALLOWED" for f in res["findings"])


def test_fw233d_aws_classic_elb_moto_sandbox():
    with mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        vpc = ec2.create_vpc(CidrBlock="10.32.0.0/16")["Vpc"]["VpcId"]
        sub = ec2.create_subnet(VpcId=vpc, CidrBlock="10.32.1.0/24")["Subnet"]["SubnetId"]
        elb = boto3.client("elb", region_name="us-east-1")
        elb.create_load_balancer(
            LoadBalancerName="mmit-legacy-clb",
            Listeners=[{"Protocol": "HTTP", "LoadBalancerPort": 80, "InstanceProtocol": "HTTP", "InstancePort": 80}],
            Subnets=[sub],
        )
        res = fw233d.audit_aws_classic_elbs({"region": "us-east-1", "mode": "sandbox"}, elb_client=elb)
        assert res["clb_count"] == 1
        codes = {f["code"] for f in res["findings"]}
        assert {"CLB-LEGACY-NO-WAFV2", "CLB-CLEARTEXT-LISTENER"} <= codes


def test_fw_v3480_api_routes_registered(monkeypatch):
    _patch_apiq(monkeypatch)
    r1 = asyncio.run(fw233a.api_cf_doh_bimi_vmc_audit(_DummyReq({
        "domain": "example.org",
        "doh_response": {"Status": 0, "Answer": [{"type": 16, "data": '"v=BIMI1; l=https://example.org/a.svg; a=https://example.org/v.pem"'}]},
    })))
    assert r1["risk_level"] == "pass"

    r2 = asyncio.run(fw233b.api_aws_route_table_audit(_DummyReq({"route_tables": []})))
    assert r2["risk_level"] == "pass"

    r3 = asyncio.run(fw233c.api_aws_ec2_imdsv2_eni_audit(_DummyReq({"instances": []})))
    assert r3["risk_level"] == "pass"

    r4 = asyncio.run(fw233d.api_aws_classic_elb_audit(_DummyReq({"classic_elbs": []})))
    assert r4["risk_level"] == "pass"
