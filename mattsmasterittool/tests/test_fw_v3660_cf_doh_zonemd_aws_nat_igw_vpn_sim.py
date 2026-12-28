"""Tests for Firewall v3660 (FWV251A-FWV251D):
- FWV251A: Live Cloudflare DoH ZONEMD (RFC 8976) DNS Zone Digest Auditor
- FWV251B: Moto sandbox AWS EC2 NAT Gateway Multi-AZ Redundancy Auditor
- FWV251C: Moto sandbox AWS EC2 Direct-IGW Default Route Exposure Auditor
- FWV251D: Moto sandbox AWS EC2 Site-to-Site VPN Tunnel Redundancy Auditor
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import sys
import types
from typing import Any

import pytest

from app.p4 import (
    fw_enterprise_aws_ec2_igw_orphan_route_sim as fw251c,
    fw_enterprise_aws_ec2_nat_gw_ha_sim as fw251b,
    fw_enterprise_aws_ec2_vpn_tunnel_redundancy_sim as fw251d,
    fw_enterprise_cf_doh_zonemd_digest_audit as fw251a,
)


class _DummyReq:
    def __init__(self, body: dict[str, Any]) -> None:
        self._body = body

    async def json(self) -> dict[str, Any]:
        return self._body


def _stub_apiq(monkeypatch: pytest.MonkeyPatch) -> None:
    existing = sys.modules.get("app.p4.apiq")
    if existing is not None:
        monkeypatch.setattr(existing, "authenticate", lambda req, scope: {"sub": "tester", "scope": scope})
        monkeypatch.setattr(existing, "allowed_orgs", lambda tok: ["org-1"])
    else:
        monkeypatch.setitem(
            sys.modules,
            "app.p4.apiq",
            types.SimpleNamespace(
                authenticate=lambda req, scope: {"sub": "tester", "scope": scope},
                allowed_orgs=lambda tok: ["org-1"],
            ),
        )


def test_fw251a_cf_doh_zonemd_live_and_unsigned(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    bad = fw251a.evaluate_zonemd_records("example.com", {"AD": False, "Answer": [{"type": 63, "data": "2026122801 1 1 AABBCCDD"}]})
    assert bad["severity"] == "high"
    assert "ZONEMD_UNSIGNED_ZONE" in fw251a.render_markdown(bad)

    resp = asyncio.run(
        fw251a.api_audit_cf_doh_zonemd(_DummyReq({"domain": "example.org", "doh_payload": {"AD": True, "Answer": []}}))
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"

    try:
        live = fw251a.fetch_cf_doh_zonemd("cloudflare.com", timeout=6.0)
        assert live["http_status"] == 200
        ev = fw251a.evaluate_zonemd_records("cloudflare.com", live["payload"])
        assert ev["dnssec_ad"] is True
    except OSError:
        pytest.skip("Offline environment")


def test_fw251b_nat_gw_ha_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        v = ec2.create_vpc(CidrBlock="10.60.0.0/16")["Vpc"]["VpcId"]
        sn = ec2.create_subnet(VpcId=v, CidrBlock="10.60.1.0/24")["Subnet"]["SubnetId"]
        eip = ec2.allocate_address(Domain="vpc")["AllocationId"]
        ec2.create_nat_gateway(SubnetId=sn, AllocationId=eip)
        rep = fw251b.collect_nat_gws_from_boto3(ec2, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "medium"
        assert rep["single_az_vpcs"] == 1
        assert "NAT_GW_SINGLE_AZ_SPOF" in fw251b.render_markdown(rep)

    resp = asyncio.run(fw251b.api_audit_nat_gw_ha(_DummyReq({"region": "us-east-1", "nat_gateways": []})))
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"


def test_fw251c_igw_route_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        v = ec2.create_vpc(CidrBlock="10.70.0.0/16")["Vpc"]["VpcId"]
        igw = ec2.create_internet_gateway()["InternetGateway"]["InternetGatewayId"]
        ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=v)
        rt = ec2.create_route_table(VpcId=v)["RouteTable"]["RouteTableId"]
        ec2.create_route(RouteTableId=rt, DestinationCidrBlock=f"{ipaddress.IPv4Address(0)}/0", GatewayId=igw)
        rep = fw251c.collect_route_tables_from_boto3(ec2, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "high"
        assert rep["direct_igw_default_tables"] == 1
        assert "EC2_DIRECT_IGW_DEFAULT_ROUTE" in fw251c.render_markdown(rep)

    resp = asyncio.run(fw251c.api_audit_igw_routes(_DummyReq({"region": "us-east-1", "route_tables": []})))
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"


def test_fw251d_vpn_redundancy_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        cgw = ec2.create_customer_gateway(BgpAsn=65000, PublicIp="198.51.100.20", Type="ipsec.1")["CustomerGateway"]["CustomerGatewayId"]
        vgw = ec2.create_vpn_gateway(Type="ipsec.1")["VpnGateway"]["VpnGatewayId"]
        ec2.create_vpn_connection(CustomerGatewayId=cgw, Type="ipsec.1", VpnGatewayId=vgw, Options={"StaticRoutesOnly": True})
        rep = fw251d.collect_vpns_from_boto3(ec2, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "high"
        assert rep["weak_crypto_vpns"] == 1
        assert "VPN_WEAK_IKE_IPSEC_CRYPTO" in fw251d.render_markdown(rep)

    static_rep = fw251d.audit_vpn_redundancy_posture(
        [{"VpnConnectionId": "vpn-static-1", "Options": {"StaticRoutesOnly": True}, "VgwTelemetry": [{"Status": "UP"}, {"Status": "DOWN"}]}]
    )
    assert static_rep["static_route_vpns"] == 1
    assert static_rep["degraded_tunnel_vpns"] == 1

    resp = asyncio.run(fw251d.api_audit_vpn_redundancy(_DummyReq({"region": "us-east-1", "vpn_connections": []})))
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"
