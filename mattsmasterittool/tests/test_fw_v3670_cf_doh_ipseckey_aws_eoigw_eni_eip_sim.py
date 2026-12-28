"""Tests for Firewall v3670 (FWV252A-FWV252D):
- FWV252A: Live Cloudflare DoH IPSECKEY (RFC 4025) Auditor
- FWV252B: Moto sandbox AWS EC2 IPv6 Egress-Only IGW Auditor
- FWV252C: Moto sandbox AWS EC2 ENI SourceDestCheck Anti-Spoofing Auditor
- FWV252D: Moto sandbox AWS EC2 Unassociated Elastic IP Auditor
"""
from __future__ import annotations

import asyncio
import json
import sys
import types
from typing import Any

import pytest

from app.p4 import (
    fw_enterprise_aws_ec2_eni_srcdest_check_sim as fw252c,
    fw_enterprise_aws_ec2_eoigw_ipv6_egress_sim as fw252b,
    fw_enterprise_aws_ec2_unassociated_eip_sim as fw252d,
    fw_enterprise_cf_doh_ipseckey_audit as fw252a,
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


def test_fw252a_cf_doh_ipseckey_live_and_unsigned(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    bad = fw252a.evaluate_ipseckey_records("example.com", {"AD": False, "Answer": [{"type": 45, "data": "10 1 1 198.51.100.1 AABB"}]})
    assert bad["severity"] == "high"
    assert bad["weak_algorithm_records"] == 1
    assert "IPSECKEY_UNSIGNED_ZONE" in fw252a.render_markdown(bad)

    resp = asyncio.run(
        fw252a.api_audit_cf_doh_ipseckey(_DummyReq({"domain": "example.org", "doh_payload": {"AD": True, "Answer": []}}))
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"

    try:
        live = fw252a.fetch_cf_doh_ipseckey("cloudflare.com", timeout=6.0)
        assert live["http_status"] == 200
        assert fw252a.evaluate_ipseckey_records("cloudflare.com", live["payload"])["dnssec_ad"] is True
    except OSError:
        pytest.skip("Offline environment")


def test_fw252b_eoigw_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        v = ec2.create_vpc(CidrBlock="10.81.0.0/16")["Vpc"]["VpcId"]
        ec2.create_egress_only_internet_gateway(VpcId=v)
        rep = fw252b.collect_eoigws_from_boto3(ec2, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["untagged_eoigws"] == 1
        assert "EOIGW_MISSING_TAGS" in fw252b.render_markdown(rep)

    resp = asyncio.run(fw252b.api_audit_eoigw(_DummyReq({"region": "us-east-1", "eoigws": []})))
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"


def test_fw252c_eni_srcdest_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        v = ec2.create_vpc(CidrBlock="10.82.0.0/16")["Vpc"]["VpcId"]
        sn = ec2.create_subnet(VpcId=v, CidrBlock="10.82.1.0/24")["Subnet"]["SubnetId"]
        eni = ec2.create_network_interface(SubnetId=sn)["NetworkInterface"]["NetworkInterfaceId"]
        ec2.modify_network_interface_attribute(NetworkInterfaceId=eni, SourceDestCheck={"Value": False})
        rep = fw252c.collect_enis_from_boto3(ec2, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "high"
        assert rep["srcdest_disabled_enis"] == 1
        assert "ENI_SOURCE_DEST_CHECK_DISABLED" in fw252c.render_markdown(rep)

    resp = asyncio.run(fw252c.api_audit_eni_srcdest(_DummyReq({"region": "us-east-1", "network_interfaces": []})))
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"


def test_fw252d_unassociated_eip_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        ec2.allocate_address(Domain="vpc")
        rep = fw252d.collect_eips_from_boto3(ec2, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "medium"
        assert rep["unassociated_eips"] == 1
        assert "EIP_UNASSOCIATED_ORPHAN" in fw252d.render_markdown(rep)

    resp = asyncio.run(fw252d.api_audit_unassociated_eip(_DummyReq({"region": "us-east-1", "addresses": []})))
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"
