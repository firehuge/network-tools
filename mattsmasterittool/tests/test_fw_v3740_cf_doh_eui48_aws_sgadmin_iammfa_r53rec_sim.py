"""Tests for Firewall v3740 (FWV259A-FWV259D): live CF DoH EUI48 + Moto sandbox AWS SG/IAM/R53."""
from __future__ import annotations

import ipaddress
import sys
import types

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_aws_ec2_sg_admin_ports_sim as FWV259B,
    fw_enterprise_aws_iam_user_mfa_keys_sim as FWV259C,
    fw_enterprise_aws_route53_record_hygiene_sim as FWV259D,
    fw_enterprise_cf_doh_eui48_audit as FWV259A,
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


def test_fwv259a_cf_doh_eui48_live_and_fixture(monkeypatch):
    _stub_apiq(monkeypatch)
    live = FWV259A.audit_cf_doh_eui48(domains=["cloudflare.com"])
    assert live["total_domains"] == 1
    assert live["rows"][0]["http_status"] == 200
    assert live["rows"][0]["dnssec_ad"] is True

    fix = FWV259A.audit_cf_doh_eui48(
        domains=["mac-leak.example.org"],
        fixture_responses={
            "mac-leak.example.org": {
                "Status": 0,
                "AD": True,
                "Answer": [{"type": 108, "data": "00-11-22-33-44-55"}],
            }
        },
    )
    row = fix["rows"][0]
    assert row["eui48_count"] == 1
    assert row["global_oui_count"] == 1
    assert row["risk_level"] == "high"

    app = FastAPI()
    FWV259A.register(app)
    tc = TestClient(app)
    r = tc.post(
        "/api/v1/network/cf-doh-eui48/audit",
        json={"domains": ["mac-leak.example.org"], "fixture_responses": {"mac-leak.example.org": {"Status": 0, "AD": True, "Answer": []}}},
    )
    assert r.status_code == 200
    assert r.json()["rows"][0]["risk_level"] == "low"


def test_fwv259b_moto_aws_ec2_sg_admin_ports(monkeypatch):
    moto = pytest.importorskip("moto")
    import boto3

    _stub_apiq(monkeypatch)
    any_v4 = f"{ipaddress.IPv4Address(0)}/0"
    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        vpc = ec2.create_vpc(CidrBlock="10.22.0.0/16")["Vpc"]["VpcId"]
        sg_open = ec2.create_security_group(GroupName="open-admin", Description="open", VpcId=vpc)["GroupId"]
        ec2.authorize_security_group_ingress(
            GroupId=sg_open,
            IpPermissions=[
                {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": any_v4}]},
                {"IpProtocol": "tcp", "FromPort": 3389, "ToPort": 3389, "IpRanges": [{"CidrIp": any_v4}]},
            ],
        )
        sg_safe = ec2.create_security_group(GroupName="safe-web", Description="safe", VpcId=vpc)["GroupId"]
        ec2.authorize_security_group_ingress(
            GroupId=sg_safe,
            IpPermissions=[{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": any_v4}]}],
        )
        res = FWV259B.audit_aws_ec2_sg_admin_ports(group_ids=[sg_open, sg_safe], client=ec2)
        assert res["verification_tier"] == "sandbox"
        assert res["high_risk_count"] == 1
        by_id = {r["group_id"]: r for r in res["rows"]}
        assert by_id[sg_open]["exposed_count"] == 2
        assert by_id[sg_safe]["risk_level"] == "low"

        app = FastAPI()
        FWV259B.register(app)
        tc = TestClient(app)
        r = tc.post("/api/v1/network/aws-ec2-sg-admin-ports-sim/audit", json={"region": "us-east-1", "group_ids": [sg_open]})
        assert r.status_code == 200
        assert r.json()["rows"][0]["risk_level"] == "high"


def test_fwv259c_moto_aws_iam_user_mfa_keys(monkeypatch):
    moto = pytest.importorskip("moto")
    import boto3

    _stub_apiq(monkeypatch)
    with moto.mock_aws():
        iam = boto3.client("iam", region_name="us-east-1")
        iam.create_user(UserName="svc-dual-key")
        iam.create_access_key(UserName="svc-dual-key")
        iam.create_access_key(UserName="svc-dual-key")
        iam.create_user(UserName="clean-user")
        res = FWV259C.audit_aws_iam_user_mfa_keys(client=iam)
        assert res["verification_tier"] == "sandbox"
        assert res["total_users"] == 2
        by_name = {r["user_name"]: r for r in res["rows"]}
        assert by_name["svc-dual-key"]["risk_level"] == "high"
        assert by_name["svc-dual-key"]["active_access_keys"] == 2
        assert by_name["clean-user"]["risk_level"] == "medium"

        app = FastAPI()
        FWV259C.register(app)
        tc = TestClient(app)
        r = tc.post("/api/v1/network/aws-iam-user-mfa-keys-sim/audit", json={"region": "us-east-1"})
        assert r.status_code == 200
        assert r.json()["total_users"] == 2


def test_fwv259d_moto_aws_route53_record_hygiene(monkeypatch):
    moto = pytest.importorskip("moto")
    import boto3

    _stub_apiq(monkeypatch)
    with moto.mock_aws():
        r53 = boto3.client("route53", region_name="us-east-1")
        z_pub = r53.create_hosted_zone(Name="public-leak.example.org", CallerReference="pub-1")["HostedZone"]["Id"]
        r53.change_resource_record_sets(
            HostedZoneId=z_pub,
            ChangeBatch={
                "Changes": [
                    {
                        "Action": "UPSERT",
                        "ResourceRecordSet": {
                            "Name": "db.public-leak.example.org.",
                            "Type": "A",
                            "TTL": 300,
                            "ResourceRecords": [{"Value": "10.0.5.12"}],
                        },
                    }
                ]
            },
        )
        z_clean = r53.create_hosted_zone(Name="clean-edge.example.net", CallerReference="pub-2")["HostedZone"]["Id"]
        r53.change_resource_record_sets(
            HostedZoneId=z_clean,
            ChangeBatch={
                "Changes": [
                    {
                        "Action": "UPSERT",
                        "ResourceRecordSet": {
                            "Name": "www.clean-edge.example.net.",
                            "Type": "A",
                            "TTL": 300,
                            "ResourceRecords": [{"Value": "198.51.100.10"}],
                        },
                    }
                ]
            },
        )
        res = FWV259D.audit_aws_route53_record_hygiene(client=r53)
        assert res["verification_tier"] == "sandbox"
        assert res["total_zones"] == 2
        assert res["high_risk_count"] == 1
        by_name = {r["zone_name"]: r for r in res["rows"]}
        assert by_name["public-leak.example.org."]["public_rfc1918_leaks"] == 1
        assert by_name["clean-edge.example.net."]["risk_level"] == "low"

        app = FastAPI()
        FWV259D.register(app)
        tc = TestClient(app)
        r = tc.post("/api/v1/network/aws-route53-record-hygiene-sim/audit", json={"region": "us-east-1"})
        assert r.status_code == 200
        assert r.json()["total_zones"] == 2
