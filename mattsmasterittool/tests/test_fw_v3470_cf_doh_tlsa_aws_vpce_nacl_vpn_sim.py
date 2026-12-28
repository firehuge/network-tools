"""Tests for Firewall wave v3470 (FWV232A-FWV232D): Live CF DoH TLSA + Moto AWS VPCE/NACL/VPN."""
from __future__ import annotations

import asyncio
import json
import sys
import types

import pytest
import boto3

moto = pytest.importorskip("moto")
mock_aws = moto.mock_aws

import app.p4 as p4_pkg
from app.p4 import (
    fw_enterprise_aws_nacl_stateless_egress_sandbox_sim_fw_auditor as fw232c,
    fw_enterprise_aws_site2site_vpn_ipsec_sandbox_sim_fw_auditor as fw232d,
    fw_enterprise_aws_vpc_endpoint_privatelink_sandbox_sim_fw_auditor as fw232b,
    fw_enterprise_cf_doh_tlsa_dane_rfc6698_fw_auditor as fw232a,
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


def test_fw232a_cf_doh_tlsa_dane_offline():
    res_good = fw232a.audit_cf_doh_tlsa_dane({
        "qname": "_443._tcp.www.example.org",
        "doh_response": {
            "Status": 0,
            "AD": True,
            "Answer": [{"type": 52, "data": "3 1 1 AABBCCDD11223344"}],
        },
    })
    assert res_good["risk_level"] == "pass"
    assert res_good["tlsa_count"] == 1
    assert res_good["dnssec_ad"] is True

    res_bad = fw232a.audit_cf_doh_tlsa_dane({
        "qname": "_443._tcp.insecure.example.org",
        "doh_response": {
            "Status": 0,
            "AD": False,
            "Answer": [{"type": 52, "data": "0 0 0 AABBCCDD"}],
        },
    })
    assert res_bad["risk_level"] == "critical"
    codes = {f["code"] for f in res_bad["findings"]}
    assert "TLSA-DNSSEC-AD-MISSING" in codes
    assert "TLSA-EXACT-MATCH-BLOAT" in codes


def test_fw232b_aws_vpce_privatelink_moto_sandbox():
    with mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        vpc = ec2.create_vpc(CidrBlock="10.20.0.0/16")["Vpc"]["VpcId"]
        ec2.create_vpc_endpoint(
            VpcId=vpc,
            ServiceName="com.amazonaws.us-east-1.s3",
            VpcEndpointType="Gateway",
            PolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"}],
            }),
        )
        res = fw232b.audit_aws_vpc_endpoints({"region": "us-east-1", "mode": "sandbox"}, ec2_client=ec2)
        assert res["endpoint_count"] == 1
        assert res["risk_level"] == "high"
        assert any(f["code"] == "VPCE-WILDCARD-EXFIL-POLICY" for f in res["findings"])


def test_fw232c_aws_nacl_stateless_moto_sandbox():
    with mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        vpc = ec2.create_vpc(CidrBlock="10.21.0.0/16")["Vpc"]["VpcId"]
        nacl = ec2.create_network_acl(VpcId=vpc)["NetworkAcl"]["NetworkAclId"]
        ec2.create_network_acl_entry(
            NetworkAclId=nacl,
            RuleNumber=100,
            Protocol="6",
            RuleAction="allow",
            Egress=False,
            CidrBlock="0.0.0.0/0",
            PortRange={"From": 22, "To": 22},
        )
        res = fw232c.audit_aws_network_acls({"region": "us-east-1", "mode": "sandbox"}, ec2_client=ec2)
        assert res["nacl_count"] >= 1
        codes = {f["code"] for f in res["findings"]}
        assert "NACL-INBOUND-SENSITIVE-PORT-OPEN" in codes


def test_fw232d_aws_site2site_vpn_moto_sandbox():
    with mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        cgw = ec2.create_customer_gateway(BgpAsn=65000, PublicIp="198.51.100.20", Type="ipsec.1")["CustomerGateway"]["CustomerGatewayId"]
        vgw = ec2.create_vpn_gateway(Type="ipsec.1")["VpnGateway"]["VpnGatewayId"]
        ec2.create_vpn_connection(
            CustomerGatewayId=cgw,
            Type="ipsec.1",
            VpnGatewayId=vgw,
            Options={"StaticRoutesOnly": True},
        )
        res_live = fw232d.audit_aws_vpn_connections({"region": "us-east-1", "mode": "sandbox"}, ec2_client=ec2)
        assert res_live["vpn_count"] == 1

    res_weak = fw232d.audit_aws_vpn_connections({
        "region": "us-east-1",
        "mode": "sandbox",
        "vpn_connections": [{
            "VpnConnectionId": "vpn-0123456789abcdef0",
            "State": "available",
            "Options": {
                "StaticRoutesOnly": True,
                "TunnelOptions": [{
                    "IKEVersions": [{"Value": "ikev1"}],
                    "Phase1IntegrityAlgorithms": [{"Value": "SHA1"}],
                }],
            },
            "VgwTelemetry": [{"Status": "UP"}, {"Status": "DOWN"}],
        }],
    })
    codes = {f["code"] for f in res_weak["findings"]}
    assert {"VPN-STATIC-ROUTES-NO-BGP", "VPN-SINGLE-TUNNEL-NO-HA", "VPN-LEGACY-IKEV1-ENABLED", "VPN-WEAK-SHA1-INTEGRITY"} <= codes


def test_fw_v3470_api_routes_registered(monkeypatch):
    _patch_apiq(monkeypatch)
    r1 = asyncio.run(fw232a.api_cf_doh_tlsa_dane_audit(_DummyReq({
        "qname": "_443._tcp.www.example.org",
        "doh_response": {"Status": 0, "AD": True, "Answer": [{"type": 52, "data": "3 1 1 AABBCC"}]},
    })))
    assert r1["risk_level"] == "pass"

    r2 = asyncio.run(fw232b.api_aws_vpce_privatelink_audit(_DummyReq({"vpc_endpoints": []})))
    assert r2["risk_level"] == "pass"

    r3 = asyncio.run(fw232c.api_aws_nacl_stateless_audit(_DummyReq({"network_acls": []})))
    assert r3["risk_level"] == "pass"

    r4 = asyncio.run(fw232d.api_aws_site2site_vpn_audit(_DummyReq({"vpn_connections": []})))
    assert r4["risk_level"] == "pass"
