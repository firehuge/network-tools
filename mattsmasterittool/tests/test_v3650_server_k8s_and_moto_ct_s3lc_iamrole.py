import json

import pytest

from app.p4.sbom import (
    audit_aws_cloudtrail_s3lc_iam_inline_posture,
    audit_kubernetes_cluster_fleet_lifecycle,
    fetch_kubernetes_release_schedule,
)


def test_live_kubernetes_release_schedule():
    res = fetch_kubernetes_release_schedule()
    assert res["schema"] == "mmit.server.kubernetes_release_schedule.v1"
    assert res["active_minor_count"] >= 3
    assert res["latest_minor"] and "." in res["latest_minor"]


def test_kubernetes_cluster_fleet_lifecycle_scoring():
    by_minor = {
        "1.38": {"minor": "1.38", "latest_patch": "1.38.0", "maintenance_start": "2027-12-28", "eol_date": "2028-02-28"},
        "1.37": {"minor": "1.37", "latest_patch": "1.37.4", "maintenance_start": "2026-12-01", "eol_date": "2027-10-28"},
    }
    rep = audit_kubernetes_cluster_fleet_lifecycle(
        [
            {"cluster": "prod-east", "installed_version": "v1.38.0"},
            {"cluster": "prod-west", "installed_version": "v1.37.1"},
            {"cluster": "legacy-eks", "installed_version": "v1.30.5"},
        ],
        by_minor=by_minor,
        as_of_date="2026-12-28",
    )
    assert rep["schema"] == "mmit.server.kubernetes_fleet_lifecycle.v1"
    assert rep["clusters_audited"] == 3
    types = {f["type"] for f in rep["findings"]}
    assert "eol_kubernetes_minor_version" in types
    assert "kubernetes_patch_drift" in types
    assert "kubernetes_maintenance_mode_minor" in types
    assert rep["score"] < 50


def test_moto_aws_cloudtrail_s3lc_iam_inline_findings():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ct = boto3.client("cloudtrail", region_name="us-east-1")
        s3 = boto3.client("s3", region_name="us-east-1")
        iam = boto3.client("iam", region_name="us-east-1")

        s3.create_bucket(Bucket="srv-ct-logs-bad")
        ct.create_trail(Name="srv-stopped-trail", S3BucketName="srv-ct-logs-bad")

        trust = json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}],
        })
        iam.create_role(RoleName="srv-overpriv-role", AssumeRolePolicyDocument=trust)
        iam.put_role_policy(
            RoleName="srv-overpriv-role",
            PolicyName="admin-inline",
            PolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
            }),
        )

        rep = audit_aws_cloudtrail_s3lc_iam_inline_posture(
            cloudtrail_client=ct,
            s3_client=s3,
            iam_client=iam,
            region="us-east-1",
        )
        assert rep["schema"] == "mmit.server.aws_cloudtrail_s3lc_iam_inline_posture.v1"
        assert rep["trails_checked"] == 1
        assert rep["buckets_checked"] == 1
        assert rep["roles_checked"] == 1
        types = {f["type"] for f in rep["findings"]}
        assert "aws_cloudtrail_not_logging" in types
        assert "aws_cloudtrail_missing_kms_encryption" in types
        assert "aws_s3_bucket_missing_lifecycle_config" in types
        assert "aws_iam_role_inline_admin_wildcard" in types
        assert rep["grade"] == "F"


def test_moto_aws_cloudtrail_s3lc_iam_inline_clean():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ct = boto3.client("cloudtrail", region_name="us-east-1")
        s3 = boto3.client("s3", region_name="us-east-1")
        iam = boto3.client("iam", region_name="us-east-1")
        kms = boto3.client("kms", region_name="us-east-1")

        key_id = kms.create_key(Description="srv-ct-key")["KeyMetadata"]["KeyId"]
        s3.create_bucket(Bucket="srv-ct-logs-good")
        s3.put_bucket_lifecycle_configuration(
            Bucket="srv-ct-logs-good",
            LifecycleConfiguration={
                "Rules": [{
                    "ID": "expire-old",
                    "Status": "Enabled",
                    "Filter": {"Prefix": ""},
                    "Expiration": {"Days": 365},
                }]
            },
        )
        ct.create_trail(Name="srv-good-trail", S3BucketName="srv-ct-logs-good", KmsKeyId=key_id)
        ct.start_logging(Name="srv-good-trail")

        trust = json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}],
        })
        iam.create_role(RoleName="srv-scoped-role", AssumeRolePolicyDocument=trust)
        iam.put_role_policy(
            RoleName="srv-scoped-role",
            PolicyName="readonly-inline",
            PolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::srv-ct-logs-good/*"}],
            }),
        )

        rep = audit_aws_cloudtrail_s3lc_iam_inline_posture(
            cloudtrail_client=ct,
            s3_client=s3,
            iam_client=iam,
            region="us-east-1",
        )
        assert rep["score"] == 100
        assert rep["grade"] == "A"
        assert rep["findings"] == []
