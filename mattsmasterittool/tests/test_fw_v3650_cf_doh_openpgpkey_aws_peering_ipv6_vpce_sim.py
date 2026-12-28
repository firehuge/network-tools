"""Tests for Firewall v3650 (FWV250A-FWV250D):
- FWV250A: Live Cloudflare DoH OPENPGPKEY (RFC 7929) DANE-for-OpenPGP Auditor
- FWV250B: Moto sandbox AWS EC2 VPC Peering Cross-Account Perimeter Auditor
- FWV250C: Moto sandbox AWS EC2 Security Group IPv6 (::/0) Admin Ingress Auditor
- FWV250D: Moto sandbox AWS EC2 VPC Endpoint Wildcard Policy Auditor
"""
from __future__ import annotations

import asyncio
import base64
import json
import sys
import types
from typing import Any

import pytest

from app.p4 import (
    fw_enterprise_aws_ec2_sg_ipv6_unrestricted_sim as fw250c,
    fw_enterprise_aws_ec2_vpc_peering_cross_acct_sim as fw250b,
    fw_enterprise_aws_ec2_vpce_wildcard_policy_sim as fw250d,
    fw_enterprise_cf_doh_openpgpkey_email_audit as fw250a,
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


def test_fw250a_cf_doh_openpgpkey_live_and_unsigned(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    b64_key = base64.b64encode(b"0123456789abcdef0123456789abcdef").decode("ascii")
    bad = fw250a.evaluate_openpgpkey_records("example.com", {"AD": False, "Answer": [{"type": 61, "data": b64_key}]})
    assert bad["severity"] == "high"
    assert "OPENPGPKEY_UNSIGNED_ZONE" in fw250a.render_markdown(bad)

    resp = asyncio.run(
        fw250a.api_audit_cf_doh_openpgpkey(_DummyReq({"qname": "example.org", "doh_payload": {"AD": True, "Answer": []}}))
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"

    try:
        live = fw250a.fetch_cf_doh_openpgpkey("cloudflare.com", timeout=6.0)
        assert live["http_status"] == 200
        ev = fw250a.evaluate_openpgpkey_records("cloudflare.com", live["payload"])
        assert ev["dnssec_ad"] is True
    except OSError:
        pytest.skip("Offline environment")


def test_fw250b_vpc_peering_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        v1 = ec2.create_vpc(CidrBlock="10.10.0.0/16")["Vpc"]["VpcId"]
        v2 = ec2.create_vpc(CidrBlock="10.20.0.0/16")["Vpc"]["VpcId"]
        ec2.create_vpc_peering_connection(VpcId=v1, PeerVpcId=v2)
        rep = fw250b.collect_vpc_peerings_from_boto3(ec2, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["peerings_audited"] == 1

    bad = fw250b.audit_vpc_peering_posture(
        [{"VpcPeeringConnectionId": "pcx-1", "RequesterVpcInfo": {"OwnerId": "111111111111"}, "AccepterVpcInfo": {"OwnerId": "222222222222"}, "Status": {"Code": "active"}}],
        region="us-east-1",
    )
    assert bad["severity"] == "high"
    assert bad["cross_account_peerings"] == 1
    assert "VPC_PEERING_CROSS_ACCOUNT" in fw250b.render_markdown(bad)

    resp = asyncio.run(fw250b.api_audit_vpc_peering(_DummyReq({"region": "us-east-1", "vpc_peering_connections": []})))
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"


def test_fw250c_sg_ipv6_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        v1 = ec2.create_vpc(CidrBlock="10.30.0.0/16")["Vpc"]["VpcId"]
        sg = ec2.create_security_group(GroupName="ipv6-ssh-open", Description="test", VpcId=v1)["GroupId"]
        ec2.authorize_security_group_ingress(
            GroupId=sg,
            IpPermissions=[{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}],
        )
        rep = fw250c.collect_sg_ipv6_from_boto3(ec2, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "high"
        assert rep["ipv6_open_admin_sgs"] == 1
        assert "EC2_SG_IPV6_WORLD_ADMIN_INGRESS" in fw250c.render_markdown(rep)

    resp = asyncio.run(fw250c.api_audit_sg_ipv6(_DummyReq({"region": "us-east-1", "security_groups": []})))
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"


def test_fw250d_vpce_wildcard_policy_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        v1 = ec2.create_vpc(CidrBlock="10.40.0.0/16")["Vpc"]["VpcId"]
        ec2.create_vpc_endpoint(
            VpcId=v1,
            ServiceName="com.amazonaws.us-east-1.s3",
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"}]}),
        )
        rep = fw250d.collect_vpce_from_boto3(ec2, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "high"
        assert rep["wildcard_policy_endpoints"] == 1
        assert "VPCE_UNCONDITIONED_WILDCARD_POLICY" in fw250d.render_markdown(rep)

    resp = asyncio.run(fw250d.api_audit_vpce_policy(_DummyReq({"region": "us-east-1", "vpc_endpoints": []})))
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"
