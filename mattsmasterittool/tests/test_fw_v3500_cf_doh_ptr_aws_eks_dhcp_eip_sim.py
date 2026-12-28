"""Tests for Firewall wave v3500 (FWV235A-FWV235D): Live CF DoH PTR + Moto AWS EKS/DHCP/EIP."""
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
    fw_enterprise_aws_ec2_dhcp_options_dns_ntp_sandbox_sim_fw_auditor as fw235c,
    fw_enterprise_aws_ec2_eip_dangling_hijack_sandbox_sim_fw_auditor as fw235d,
    fw_enterprise_aws_eks_cluster_endpoint_cidr_sandbox_sim_fw_auditor as fw235b,
    fw_enterprise_cf_doh_ptr_fcrdns_mail_reputation_fw_auditor as fw235a,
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


def test_fw235a_cf_doh_ptr_rdns_offline():
    good = fw235a.audit_cf_doh_ptr_rdns({
        "ip": "198.51.100.10",
        "doh_response": {"Status": 0, "Answer": [{"type": 12, "data": "mail.example.org."}]},
    })
    assert good["risk_level"] == "pass"
    assert good["ptr_count"] == 1

    bad = fw235a.audit_cf_doh_ptr_rdns({
        "ip": "203.0.113.25",
        "doh_response": {"Status": 0, "Answer": [{"type": 12, "data": "dhcp-25.pool.example.net."}]},
    })
    assert bad["risk_level"] == "medium"
    assert any(f["code"] == "PTR-GENERIC-ISP-HOSTNAME" for f in bad["findings"])


def test_fw235b_aws_eks_endpoint_moto_sandbox():
    with mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        vpc = ec2.create_vpc(CidrBlock="10.50.0.0/16")["Vpc"]["VpcId"]
        sub1 = ec2.create_subnet(VpcId=vpc, CidrBlock="10.50.1.0/24", AvailabilityZone="us-east-1a")["Subnet"]["SubnetId"]
        sub2 = ec2.create_subnet(VpcId=vpc, CidrBlock="10.50.2.0/24", AvailabilityZone="us-east-1b")["Subnet"]["SubnetId"]
        eks = boto3.client("eks", region_name="us-east-1")
        eks.create_cluster(
            name="mmit-prod-eks",
            roleArn="arn:aws:iam::123456789012:role/eks-role",
            resourcesVpcConfig={"subnetIds": [sub1, sub2], "endpointPublicAccess": True, "endpointPrivateAccess": False, "publicAccessCidrs": ["0.0.0.0/0"]},
        )
        res = fw235b.audit_aws_eks_endpoints({"region": "us-east-1", "mode": "sandbox"}, eks_client=eks)
        assert res["cluster_count"] == 1
        assert res["risk_level"] == "critical"
        codes = {f["code"] for f in res["findings"]}
        assert {"EKS-PUBLIC-API-OPEN-ANY", "EKS-PRIVATE-ENDPOINT-DISABLED", "EKS-CONTROL-PLANE-AUDIT-LOGS-MISSING"} <= codes


def test_fw235c_aws_dhcp_options_moto_sandbox():
    with mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        ec2.create_dhcp_options(DhcpConfigurations=[
            {"Key": "domain-name-servers", "Values": ["198.51.100.53"]},
            {"Key": "netbios-node-type", "Values": ["2"]},
        ])
        res = fw235c.audit_aws_dhcp_options({"region": "us-east-1", "mode": "sandbox"}, ec2_client=ec2)
        assert res["dhcp_option_count"] >= 1
        codes = {f["code"] for f in res["findings"]}
        assert {"DHCP-EXTERNAL-PUBLIC-DNS-SERVER", "DHCP-LEGACY-NETBIOS-ENABLED"} <= codes


def test_fw235d_aws_eip_dangling_moto_sandbox():
    with mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        ec2.allocate_address(Domain="vpc")
        res = fw235d.audit_aws_elastic_ips({"region": "us-east-1", "mode": "sandbox"}, ec2_client=ec2)
        assert res["eip_count"] == 1
        assert res["unassociated_count"] == 1
        assert any(f["code"] == "EIP-UNASSOCIATED-DANGLING" for f in res["findings"])


def test_fw_v3500_api_routes_registered(monkeypatch):
    _patch_apiq(monkeypatch)
    r1 = asyncio.run(fw235a.api_cf_doh_ptr_rdns_audit(_DummyReq({
        "ip": "198.51.100.10",
        "doh_response": {"Status": 0, "Answer": [{"type": 12, "data": "gw.example.org."}]},
    })))
    assert r1["risk_level"] == "pass"

    r2 = asyncio.run(fw235b.api_aws_eks_endpoint_audit(_DummyReq({"clusters": []})))
    assert r2["risk_level"] == "pass"

    r3 = asyncio.run(fw235c.api_aws_dhcp_options_audit(_DummyReq({"dhcp_options": []})))
    assert r3["risk_level"] == "pass"

    r4 = asyncio.run(fw235d.api_aws_eip_dangling_audit(_DummyReq({"addresses": []})))
    assert r4["risk_level"] == "pass"
