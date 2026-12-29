import pytest

from app.p4.patching import (
    audit_aws_elasticache_cwlogs_flowlogs_posture,
    audit_openjdk_server_fleet_lifecycle,
    fetch_adoptium_temurin_releases,
)


def test_live_adoptium_openjdk_releases(monkeypatch):
    import httpx

    def fake_get(url, **kwargs):
        assert url == "https://api.adoptium.net/v3/info/available_releases"
        return httpx.Response(200, request=httpx.Request("GET", url), json={
            "available_lts_releases": [8, 11, 17, 21, 25],
            "available_releases": [8, 11, 17, 21, 25, 26],
            "most_recent_lts": 25,
            "most_recent_feature_release": 26,
            "tip_version": 29,
        })

    monkeypatch.setattr(httpx, "get", fake_get)
    res = fetch_adoptium_temurin_releases()
    assert res["schema"] == "mmit.server.adoptium_openjdk_releases.v1"
    assert 21 in res["available_lts_releases"]
    assert res["most_recent_lts"] >= 21
    assert len(res["available_releases"]) >= 5


def test_openjdk_server_fleet_lifecycle_scoring():
    release_info = {
        "available_lts_releases": [8, 11, 17, 21, 25],
        "available_releases": [8, 11, 17, 21, 24, 25, 26, 27],
        "most_recent_lts": 25,
        "most_recent_feature_release": 27,
        "tip_version": 29,
    }
    rep = audit_openjdk_server_fleet_lifecycle(
        [
            {"host": "192.0.2.10", "installed_version": "21.0.6"},
            {"host": "192.0.2.11", "installed_version": "1.8.0_432"},
            {"host": "192.0.2.12", "installed_version": "26.0.1"},
            {"host": "192.0.2.13", "installed_version": "29-ea+4"},
            {"host": "192.0.2.14", "installed_version": "14.0.2"},
        ],
        release_info=release_info,
        min_lts_major=17,
    )
    assert rep["schema"] == "mmit.server.openjdk_fleet_lifecycle.v1"
    assert rep["hosts_audited"] == 5
    types = {f["type"] for f in rep["findings"]}
    assert "java_legacy_lts_below_baseline" in types
    assert "java_non_lts_feature_release" in types
    assert "java_ea_tip_in_production" in types
    assert "java_eol_or_unsupported_major" in types
    assert rep["grade"] == "F"


def test_moto_aws_elasticache_cwlogs_flowlogs_findings():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ec = boto3.client("elasticache", region_name="us-east-1")
        logs = boto3.client("logs", region_name="us-east-1")
        ec2 = boto3.client("ec2", region_name="us-east-1")

        ec.create_replication_group(
            ReplicationGroupId="srv-redis-open",
            ReplicationGroupDescription="unencrypted",
            Engine="redis",
        )
        logs.create_log_group(logGroupName="/srv/unmanaged")
        vpc_id = ec2.create_vpc(CidrBlock="10.40.0.0/16")["Vpc"]["VpcId"]

        rep = audit_aws_elasticache_cwlogs_flowlogs_posture(
            elasticache_client=ec,
            logs_client=logs,
            ec2_client=ec2,
            region="us-east-1",
            vpc_ids=[vpc_id],
        )
        assert rep["schema"] == "mmit.server.aws_elasticache_cwlogs_flowlogs_posture.v1"
        assert rep["replication_groups_checked"] == 1
        assert rep["log_groups_checked"] == 1
        assert rep["vpcs_checked"] == 1
        types = {f["type"] for f in rep["findings"]}
        assert "aws_elasticache_no_at_rest_encryption" in types
        assert "aws_elasticache_no_transit_encryption" in types
        assert "aws_elasticache_no_auto_failover" in types
        assert "aws_cwlogs_missing_retention_policy" in types
        assert "aws_cwlogs_no_kms_encryption" in types
        assert "aws_vpc_missing_flow_logs" in types
        assert rep["score"] < 40


def test_moto_aws_elasticache_cwlogs_flowlogs_clean():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ec = boto3.client("elasticache", region_name="us-east-1")
        logs = boto3.client("logs", region_name="us-east-1")
        ec2 = boto3.client("ec2", region_name="us-east-1")

        ec.create_replication_group(
            ReplicationGroupId="srv-redis-hardened",
            ReplicationGroupDescription="hardened",
            Engine="redis",
            AtRestEncryptionEnabled=True,
            TransitEncryptionEnabled=True,
            AutomaticFailoverEnabled=True,
            NumNodeGroups=1,
            ReplicasPerNodeGroup=1,
        )
        logs.create_log_group(
            logGroupName="/srv/hardened",
            kmsKeyId="arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012",
        )
        logs.put_retention_policy(logGroupName="/srv/hardened", retentionInDays=90)
        vpc_id = ec2.create_vpc(CidrBlock="10.50.0.0/16")["Vpc"]["VpcId"]
        ec2.create_flow_logs(
            ResourceIds=[vpc_id],
            ResourceType="VPC",
            TrafficType="ALL",
            LogDestinationType="cloud-watch-logs",
            LogGroupName="/srv/hardened",
            DeliverLogsPermissionArn="arn:aws:iam::123456789012:role/srv-flow-role",
        )

        rep = audit_aws_elasticache_cwlogs_flowlogs_posture(
            elasticache_client=ec,
            logs_client=logs,
            ec2_client=ec2,
            region="us-east-1",
            vpc_ids=[vpc_id],
        )
        assert rep["score"] == 100
        assert rep["grade"] == "A"
        assert rep["findings"] == []
