import pytest

from app.p4.sbom import (
    audit_aws_sg_s3ver_iam_pwpolicy_posture,
    audit_redis_server_fleet_lifecycle,
    fetch_redis_release_lifecycle,
)


def test_live_redis_release_lifecycle():
    res = fetch_redis_release_lifecycle()
    assert res["schema"] == "mmit.server.redis_release_lifecycle.v1"
    assert res["cycle_count"] >= 8


def test_redis_server_fleet_lifecycle_scoring():
    by_cycle = {
        "8.12": {"cycle": "8.12", "eol": "", "eol_flag": False, "latest": "8.12.2"},
        "7.2": {"cycle": "7.2", "eol": "2026-08-15", "eol_flag": False, "latest": "7.2.8"},
    }
    rep = audit_redis_server_fleet_lifecycle(
        [
            {"host": "192.0.2.10", "installed_version": "8.12.2"},
            {"host": "192.0.2.11", "installed_version": "8.12.0"},
            {"host": "192.0.2.12", "installed_version": "7.2.8"},
            {"host": "192.0.2.13", "installed_version": "6.0.16"},
        ],
        by_cycle=by_cycle,
        as_of_date="2026-12-28",
    )
    assert rep["schema"] == "mmit.server.redis_fleet_lifecycle.v1"
    assert rep["hosts_audited"] == 4
    types = {f["type"] for f in rep["findings"]}
    assert "redis_patch_drift" in types
    assert "redis_eol_branch" in types
    assert "redis_eol_or_unknown_cycle" in types
    assert rep["grade"] == "F"


def test_moto_aws_sg_s3ver_iampw_findings():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        s3 = boto3.client("s3", region_name="us-east-1")
        iam = boto3.client("iam", region_name="us-east-1")

        sg_id = ec2.create_security_group(GroupName="srv-open-sg", Description="open")["GroupId"]
        ec2.authorize_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=[
                {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                {"IpProtocol": "tcp", "FromPort": 6379, "ToPort": 6379, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
            ],
        )
        s3.create_bucket(Bucket="srv-unlogged-bkt-3750")

        rep = audit_aws_sg_s3ver_iam_pwpolicy_posture(
            ec2_client=ec2,
            s3_client=s3,
            iam_client=iam,
            region="us-east-1",
            group_ids=[sg_id],
        )
        assert rep["schema"] == "mmit.server.aws_sg_s3ver_iampw_posture.v1"
        assert rep["security_groups_checked"] == 1
        assert rep["buckets_checked"] == 1
        types = {f["type"] for f in rep["findings"]}
        assert "aws_ec2_sg_unrestricted_admin_or_db_ingress" in types
        assert "aws_s3_bucket_versioning_disabled" in types
        assert "aws_s3_bucket_access_logging_disabled" in types
        assert "aws_iam_password_policy_missing" in types
        assert rep["grade"] == "F"


def test_moto_aws_sg_s3ver_iampw_clean():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        s3 = boto3.client("s3", region_name="us-east-1")
        iam = boto3.client("iam", region_name="us-east-1")

        sg_id = ec2.create_security_group(GroupName="srv-tight-sg", Description="tight")["GroupId"]
        ec2.authorize_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=[
                {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "192.0.2.0/24"}]},
            ],
        )
        s3.create_bucket(Bucket="srv-log-target-3750", ACL="log-delivery-write")
        s3.put_bucket_versioning(Bucket="srv-log-target-3750", VersioningConfiguration={"Status": "Enabled"})
        s3.put_bucket_logging(
            Bucket="srv-log-target-3750",
            BucketLoggingStatus={"LoggingEnabled": {"TargetBucket": "srv-log-target-3750", "TargetPrefix": "logs/"}},
        )
        iam.update_account_password_policy(
            MinimumPasswordLength=14,
            RequireSymbols=True,
            RequireNumbers=True,
            RequireUppercaseCharacters=True,
            RequireLowercaseCharacters=True,
            MaxPasswordAge=90,
            PasswordReusePrevention=24,
        )

        rep = audit_aws_sg_s3ver_iam_pwpolicy_posture(
            ec2_client=ec2,
            s3_client=s3,
            iam_client=iam,
            region="us-east-1",
            group_ids=[sg_id],
        )
        assert rep["score"] == 100
        assert rep["grade"] == "A"
        assert rep["findings"] == []
