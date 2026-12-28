import pytest

from app.p4.sbom import (
    audit_aws_redshift_firehose_alb_posture,
    audit_ruby_server_fleet_lifecycle,
    fetch_ruby_official_releases,
)


def test_live_ruby_official_releases():
    res = fetch_ruby_official_releases()
    assert res["schema"] == "mmit.server.ruby_official_releases.v1"
    assert res["total_releases"] >= 100
    assert len(res["active_minors"]) >= 3
    assert res["latest_stable"]


def test_ruby_server_fleet_lifecycle_scoring():
    release_info = {
        "latest_stable": "4.1.0",
        "active_minors": ["4.1", "4.0", "3.4", "3.3"],
        "by_minor": {
            "4.1": {"minor": "4.1", "latest_version": "4.1.0"},
            "3.4": {"minor": "3.4", "latest_version": "3.4.5"},
        },
    }
    rep = audit_ruby_server_fleet_lifecycle(
        [
            {"host": "192.0.2.10", "installed_version": "4.1.0"},
            {"host": "192.0.2.11", "installed_version": "3.4.1"},
            {"host": "192.0.2.12", "installed_version": "4.1.0-preview2"},
            {"host": "192.0.2.13", "installed_version": "2.7.8"},
        ],
        release_info=release_info,
    )
    assert rep["schema"] == "mmit.server.ruby_fleet_lifecycle.v1"
    assert rep["hosts_audited"] == 4
    types = {f["type"] for f in rep["findings"]}
    assert "ruby_patch_drift" in types
    assert "ruby_prerelease_in_production" in types
    assert "ruby_eol_or_unsupported_minor" in types
    assert rep["grade"] == "F"


def test_moto_aws_redshift_firehose_alb_findings():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        rs = boto3.client("redshift", region_name="us-east-1")
        fh = boto3.client("firehose", region_name="us-east-1")
        ec2 = boto3.client("ec2", region_name="us-east-1")
        elb = boto3.client("elbv2", region_name="us-east-1")

        rs.create_cluster(
            ClusterIdentifier="srv-rs-open",
            NodeType="dc2.large",
            MasterUsername="adminuser",
            MasterUserPassword="Str0ngPassword!2026",
            ClusterType="single-node",
            PubliclyAccessible=True,
            Encrypted=False,
            AutomatedSnapshotRetentionPeriod=1,
        )
        fh.create_delivery_stream(
            DeliveryStreamName="srv-fh-open",
            S3DestinationConfiguration={
                "RoleARN": "arn:aws:iam::123456789012:role/srv-fh",
                "BucketARN": "arn:aws:s3:::srv-fh-bkt",
            },
        )
        vpc = ec2.create_vpc(CidrBlock="10.61.0.0/16")["Vpc"]["VpcId"]
        s1 = ec2.create_subnet(VpcId=vpc, CidrBlock="10.61.1.0/24", AvailabilityZone="us-east-1a")["Subnet"]["SubnetId"]
        s2 = ec2.create_subnet(VpcId=vpc, CidrBlock="10.61.2.0/24", AvailabilityZone="us-east-1b")["Subnet"]["SubnetId"]
        elb.create_load_balancer(Name="srv-alb-open", Subnets=[s1, s2], Type="application")

        rep = audit_aws_redshift_firehose_alb_posture(
            redshift_client=rs,
            firehose_client=fh,
            elbv2_client=elb,
            region="us-east-1",
        )
        assert rep["schema"] == "mmit.server.aws_redshift_firehose_alb_posture.v1"
        assert rep["clusters_checked"] == 1
        assert rep["streams_checked"] == 1
        assert rep["albs_checked"] == 1
        types = {f["type"] for f in rep["findings"]}
        assert "aws_redshift_not_encrypted" in types
        assert "aws_redshift_publicly_accessible" in types
        assert "aws_redshift_short_snapshot_retention" in types
        assert "aws_firehose_stream_not_encrypted" in types
        assert "aws_elb_deletion_protection_disabled" in types
        assert "aws_elb_access_logs_disabled" in types
        assert "aws_alb_invalid_headers_not_dropped" in types
        assert rep["score"] == 0


def test_moto_aws_redshift_firehose_alb_clean():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        rs = boto3.client("redshift", region_name="us-east-1")
        fh = boto3.client("firehose", region_name="us-east-1")
        ec2 = boto3.client("ec2", region_name="us-east-1")
        elb = boto3.client("elbv2", region_name="us-east-1")

        rs.create_cluster(
            ClusterIdentifier="srv-rs-hardened",
            NodeType="dc2.large",
            MasterUsername="adminuser",
            MasterUserPassword="Str0ngPassword!2026",
            ClusterType="single-node",
            PubliclyAccessible=False,
            Encrypted=True,
            AutomatedSnapshotRetentionPeriod=14,
        )
        fh.create_delivery_stream(
            DeliveryStreamName="srv-fh-hardened",
            S3DestinationConfiguration={
                "RoleARN": "arn:aws:iam::123456789012:role/srv-fh",
                "BucketARN": "arn:aws:s3:::srv-fh-bkt",
            },
            DeliveryStreamEncryptionConfigurationInput={"KeyType": "AWS_OWNED_CMK"},
        )
        vpc = ec2.create_vpc(CidrBlock="10.62.0.0/16")["Vpc"]["VpcId"]
        s1 = ec2.create_subnet(VpcId=vpc, CidrBlock="10.62.1.0/24", AvailabilityZone="us-east-1a")["Subnet"]["SubnetId"]
        s2 = ec2.create_subnet(VpcId=vpc, CidrBlock="10.62.2.0/24", AvailabilityZone="us-east-1b")["Subnet"]["SubnetId"]
        alb_arn = elb.create_load_balancer(Name="srv-alb-hardened", Subnets=[s1, s2], Type="application")["LoadBalancers"][0]["LoadBalancerArn"]
        elb.modify_load_balancer_attributes(
            LoadBalancerArn=alb_arn,
            Attributes=[
                {"Key": "deletion_protection.enabled", "Value": "true"},
                {"Key": "access_logs.s3.enabled", "Value": "true"},
                {"Key": "access_logs.s3.bucket", "Value": "srv-alb-logs"},
                {"Key": "routing.http.drop_invalid_header_fields.enabled", "Value": "true"},
            ],
        )

        rep = audit_aws_redshift_firehose_alb_posture(
            redshift_client=rs,
            firehose_client=fh,
            elbv2_client=elb,
            region="us-east-1",
        )
        assert rep["score"] == 100
        assert rep["grade"] == "A"
        assert rep["findings"] == []
