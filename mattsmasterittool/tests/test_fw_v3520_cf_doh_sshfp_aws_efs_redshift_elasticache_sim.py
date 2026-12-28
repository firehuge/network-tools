"""Tests for Firewall v3520 (FWV237A-FWV237D): Live CF DoH SSHFP + Moto AWS EFS/Redshift/ElastiCache sandbox."""

from __future__ import annotations

import ipaddress
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_cf_doh_sshfp_dnssec_hostkey_fw_auditor as fw237a,
    fw_enterprise_aws_efs_mount_policy_tls_sandbox_sim_fw_auditor as fw237b,
    fw_enterprise_aws_redshift_public_vpc_ssl_sandbox_sim_fw_auditor as fw237c,
    fw_enterprise_aws_elasticache_tls_auth_sandbox_sim_fw_auditor as fw237d,
)


def test_fwv237a_live_cf_doh_sshfp_and_posture():
    live_res = fw237a.audit_cf_doh_sshfp("github.com", live=True)
    assert live_res["source_mode"] == "live_public_api"
    assert live_res["hostname"] == "github.com"

    good = fw237a.audit_cf_doh_sshfp(
        "bastion.example.com",
        doh_payload={
            "Status": 0,
            "AD": True,
            "Answer": [{"type": 44, "data": "4 2 " + ("ab" * 32)}],
        },
    )
    assert good["ad_dnssec"] is True
    assert good["ed25519_sha256_present"] is True
    assert good["weak_records"] == 0
    assert good["posture_score"] == 100

    bad = fw237a.audit_cf_doh_sshfp(
        "legacy.example.org",
        doh_payload={
            "Status": 0,
            "AD": False,
            "Answer": [{"type": 44, "data": "2 1 " + ("cd" * 20)}],
        },
    )
    assert bad["weak_records"] == 2
    assert bad["finding_count"] >= 4
    assert bad["posture_score"] < 50


def test_fwv237b_moto_aws_efs_mount_policy_tls_sandbox():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        efs = boto3.client("efs", region_name="us-east-1")
        vpc_id = ec2.create_vpc(CidrBlock="198.51.100.0/24")["Vpc"]["VpcId"]
        subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="198.51.100.0/25")["Subnet"]["SubnetId"]
        sg_id = ec2.create_security_group(GroupName="efs-open-sg", Description="open nfs", VpcId=vpc_id)["GroupId"]
        ec2.authorize_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=[{
                "IpProtocol": "tcp",
                "FromPort": 2049,
                "ToPort": 2049,
                "IpRanges": [{"CidrIp": f"{ipaddress.IPv4Address(0)}/0"}],
            }],
        )
        fs = efs.create_file_system(CreationToken="efs-bad-1", Encrypted=False)
        efs.create_mount_target(FileSystemId=fs["FileSystemId"], SubnetId=subnet_id, SecurityGroups=[sg_id])

        res = fw237b.audit_aws_efs_mount_policy_tls(efs_client=efs, ec2_client=ec2, region="us-east-1")
        assert res["environment_tier"] == "sandbox"
        assert res["filesystem_count"] == 1
        assert res["unencrypted_count"] == 1
        assert res["tls_policy_missing_count"] == 1
        assert res["open_nfs_sg_count"] == 1
        assert res["finding_count"] == 3


def test_fwv237c_moto_aws_redshift_public_vpc_ssl_sandbox():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        rs = boto3.client("redshift", region_name="us-east-1")
        rs.create_cluster(
            ClusterIdentifier="dw-exposed-01",
            NodeType="dc2.large",
            MasterUsername="admin",
            MasterUserPassword="Password123!",
            PubliclyAccessible=True,
            Encrypted=False,
            EnhancedVpcRouting=False,
        )
        res = fw237c.audit_aws_redshift_public_vpc_ssl(redshift_client=rs, region="us-east-1")
        assert res["environment_tier"] == "sandbox"
        assert res["cluster_count"] == 1
        assert res["public_cluster_count"] == 1
        assert res["unencrypted_count"] == 1
        assert res["enhanced_vpc_routing_disabled"] == 1
        assert res["require_ssl_missing_count"] == 1
        assert res["finding_count"] == 4


def test_fwv237d_moto_aws_elasticache_tls_auth_sandbox():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ec = boto3.client("elasticache", region_name="us-east-1")
        ec.create_replication_group(
            ReplicationGroupId="redis-open-01",
            ReplicationGroupDescription="sandbox cache",
            Engine="redis",
            TransitEncryptionEnabled=False,
            AtRestEncryptionEnabled=False,
            AutomaticFailoverEnabled=False,
        )
        res = fw237d.audit_aws_elasticache_tls_auth(elasticache_client=ec, region="us-east-1")
        assert res["environment_tier"] == "sandbox"
        assert res["replication_group_count"] == 1
        assert res["transit_tls_disabled_count"] == 1
        assert res["at_rest_unencrypted_count"] == 1
        assert res["auth_token_disabled_count"] == 1
        assert res["auto_failover_disabled_count"] == 1
        assert res["finding_count"] == 4


def test_fwv237_api_routes_order_independent(monkeypatch):
    import sys, types

    existing = sys.modules.get("app.p4.apiq")
    if existing is not None:
        monkeypatch.setattr(existing, "authenticate", lambda req, scope: {"sub": "test", "org_id": 1})
        monkeypatch.setattr(existing, "allowed_orgs", lambda tok: [1])
    else:
        stub = types.SimpleNamespace(
            authenticate=lambda req, scope: {"sub": "test", "org_id": 1},
            allowed_orgs=lambda tok: [1],
        )
        monkeypatch.setitem(sys.modules, "app.p4.apiq", stub)

    app = FastAPI()
    for mod in (fw237a, fw237b, fw237c, fw237d):
        mod.register(app)
    client = TestClient(app)

    r1 = client.post(
        "/api/v1/network/cf-doh-sshfp-dnssec-hostkey/audit",
        json={"hostname": "bastion.example.com", "doh_payload": {"Status": 0, "AD": True, "Answer": [{"type": 44, "data": "4 2 " + ("ab" * 32)}]}},
    )
    assert r1.status_code == 200 and r1.json()["grade"] == "A"

    r2 = client.post("/api/v1/network/aws-efs-mount-policy-tls-sandbox/audit", json={"region": "us-east-1", "snapshot": {"FileSystems": []}})
    assert r2.status_code == 200 and r2.json()["environment_tier"] == "sandbox"

    r3 = client.post("/api/v1/network/aws-redshift-public-vpc-ssl-sandbox/audit", json={"region": "us-east-1", "snapshot": {"Clusters": []}})
    assert r3.status_code == 200 and r3.json()["environment_tier"] == "sandbox"

    r4 = client.post("/api/v1/network/aws-elasticache-tls-auth-sandbox/audit", json={"region": "us-east-1", "snapshot": {"ReplicationGroups": []}})
    assert r4.status_code == 200 and r4.json()["environment_tier"] == "sandbox"
