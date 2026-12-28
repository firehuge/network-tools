"""Tests for Firewall wave v3490 (FWV234A-FWV234D): Live CF DoH SRV + Moto AWS NAT/IGW, PrefixList, ACM."""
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
    fw_enterprise_aws_acm_tls_cert_expiry_keyalgo_sandbox_sim_fw_auditor as fw234d,
    fw_enterprise_aws_ec2_prefix_list_sg_ref_sandbox_sim_fw_auditor as fw234c,
    fw_enterprise_aws_vpc_nat_igw_egress_ha_sandbox_sim_fw_auditor as fw234b,
    fw_enterprise_cf_doh_srv_service_discovery_fw_auditor as fw234a,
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


def test_fw234a_cf_doh_srv_offline():
    good = fw234a.audit_cf_doh_srv({
        "qname": "_imaps._tcp.example.org",
        "doh_response": {"Status": 0, "Answer": [{"type": 33, "data": "5 0 993 imap.example.org."}]},
    })
    assert good["risk_level"] == "pass"
    assert good["srv_count"] == 1

    bad = fw234a.audit_cf_doh_srv({
        "qname": "_sip._tcp.example.org",
        "doh_response": {"Status": 0, "Answer": [{"type": 33, "data": "10 0 5060 pbx.corp.internal."}]},
    })
    assert bad["risk_level"] == "high"
    codes = {f["code"] for f in bad["findings"]}
    assert {"SRV-CLEARTEXT-PORT-ADVERTISED", "SRV-INTERNAL-HOSTNAME-LEAK"} <= codes


def test_fw234b_aws_nat_igw_ha_moto_sandbox():
    with mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        vpc = ec2.create_vpc(CidrBlock="10.40.0.0/16")["Vpc"]["VpcId"]
        sub = ec2.create_subnet(VpcId=vpc, CidrBlock="10.40.1.0/24")["Subnet"]["SubnetId"]
        eip = ec2.allocate_address(Domain="vpc")["AllocationId"]
        ec2.create_nat_gateway(SubnetId=sub, AllocationId=eip)
        ec2.create_internet_gateway()
        res = fw234b.audit_aws_nat_igw_ha({"region": "us-east-1", "mode": "sandbox"}, ec2_client=ec2)
        assert res["nat_count"] == 1
        assert res["igw_count"] >= 1
        codes = {f["code"] for f in res["findings"]}
        assert {"NATGW-SINGLE-AZ-SPOF", "IGW-ORPHANED-UNATTACHED"} <= codes


def test_fw234c_aws_prefix_list_moto_sandbox():
    with mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        ec2.create_managed_prefix_list(
            PrefixListName="mmit-wide-allow",
            Entries=[{"Cidr": "0.0.0.0/0", "Description": "wildcard"}],
            MaxEntries=5,
            AddressFamily="IPv4",
        )
        res = fw234c.audit_aws_prefix_lists({"region": "us-east-1", "mode": "sandbox"}, ec2_client=ec2)
        assert res["prefix_list_count"] >= 1
        assert res["risk_level"] == "critical"
        assert any(f["code"] == "PREFIXLIST-WILDCARD-ANY-CIDR" for f in res["findings"])


def test_fw234d_aws_acm_tls_moto_sandbox():
    with mock_aws():
        acm = boto3.client("acm", region_name="us-east-1")
        acm.request_certificate(
            DomainName="*.example.org",
            ValidationMethod="DNS",
            Options={"CertificateTransparencyLoggingPreference": "DISABLED"},
        )
        res = fw234d.audit_aws_acm_certs({"region": "us-east-1", "mode": "sandbox"}, acm_client=acm)
        assert res["cert_count"] == 1
        codes = {f["code"] for f in res["findings"]}
        assert {"ACM-CT-LOGGING-DISABLED", "ACM-WILDCARD-CERT-SCOPE"} <= codes


def test_fw_v3490_api_routes_registered(monkeypatch):
    _patch_apiq(monkeypatch)
    r1 = asyncio.run(fw234a.api_cf_doh_srv_audit(_DummyReq({
        "qname": "_imaps._tcp.example.org",
        "doh_response": {"Status": 0, "Answer": [{"type": 33, "data": "5 0 993 imap.example.org."}]},
    })))
    assert r1["risk_level"] == "pass"

    r2 = asyncio.run(fw234b.api_aws_nat_igw_ha_audit(_DummyReq({"nat_gateways": [], "internet_gateways": []})))
    assert r2["risk_level"] == "pass"

    r3 = asyncio.run(fw234c.api_aws_prefix_list_audit(_DummyReq({"prefix_lists": []})))
    assert r3["risk_level"] == "pass"

    r4 = asyncio.run(fw234d.api_aws_acm_tls_audit(_DummyReq({"certificates": []})))
    assert r4["risk_level"] == "pass"
