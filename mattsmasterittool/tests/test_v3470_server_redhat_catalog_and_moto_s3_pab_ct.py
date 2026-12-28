"""v3470: Live zero-key Red Hat Ecosystem Catalog container grade auditor + Moto AWS S3 PAB/SSL & CloudTrail gate."""

import json
import pytest

from app.p4.sbom import (
    audit_aws_s3_pab_ssl_and_cloudtrail_server_posture,
    audit_server_redhat_container_grades,
    fetch_redhat_catalog_container_grade,
)


def test_redhat_catalog_validation_rejects_bad_repo():
    with pytest.raises(ValueError):
        fetch_redhat_catalog_container_grade("../evil", "ubi")
    with pytest.raises(ValueError):
        fetch_redhat_catalog_container_grade("ubi9", "bad/repo")


def test_redhat_catalog_live_zero_key_fetch_ubi9():
    meta = fetch_redhat_catalog_container_grade("ubi9", "ubi")
    assert meta["schema"] == "mmit.server.redhat_catalog_container.v1"
    assert meta["repository"] == "ubi9/ubi"
    assert meta["image_id"].startswith("sha256:")
    assert meta["freshness_grade"] in ("A", "B", "C", "D", "E", "F")


def test_redhat_container_grades_scoring():
    upstream = {
        "ubi9/ubi": {"freshness_grade": "A"},
        "ubi9/ubi-minimal": {"freshness_grade": "C"},
        "ubi8/ubi": {"freshness_grade": "F"},
    }
    res = audit_server_redhat_container_grades(
        [
            {"host": "192.0.2.100", "repository": "ubi9/ubi"},
            {"host": "192.0.2.101", "repository": "ubi9/ubi-minimal"},
            {"host": "192.0.2.102", "repository": "ubi8/ubi"},
            {"host": "192.0.2.103", "repository": "ubi7/ubi"},
        ],
        upstream,
    )
    assert res["schema"] == "mmit.server.redhat_container_grades.v1"
    assert res["images_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert types == {
        "redhat_container_aging_freshness_grade",
        "redhat_container_degraded_freshness_grade",
        "redhat_catalog_metadata_missing",
    }


def test_moto_aws_s3_pab_ssl_and_cloudtrail_live_sim():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        s3 = boto3.client("s3", region_name="us-east-1")
        ct = boto3.client("cloudtrail", region_name="us-east-1")

        # 1 hardened bucket + 1 weak bucket
        s3.create_bucket(Bucket="mmit-hardened-bkt")
        s3.put_public_access_block(
            Bucket="mmit-hardened-bkt",
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )
        s3.put_bucket_policy(
            Bucket="mmit-hardened-bkt",
            Policy=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{
                    "Sid": "DenyInsecureTransport",
                    "Effect": "Deny",
                    "Principal": "*",
                    "Action": "s3:*",
                    "Resource": [
                        "arn:aws:s3:::mmit-hardened-bkt",
                        "arn:aws:s3:::mmit-hardened-bkt/*",
                    ],
                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                }],
            }),
        )
        s3.create_bucket(Bucket="mmit-weak-bkt")

        # 1 single-region trail without log file validation
        ct.create_trail(
            Name="mmit-weak-trail",
            S3BucketName="mmit-hardened-bkt",
            IsMultiRegionTrail=False,
            EnableLogFileValidation=False,
        )

        report = audit_aws_s3_pab_ssl_and_cloudtrail_server_posture(
            s3_client=s3,
            cloudtrail_client=ct,
            region="us-east-1",
        )
        assert report["schema"] == "mmit.server.aws_s3_pab_ssl_cloudtrail_posture.v1"
        assert report["buckets_checked"] == 2
        assert report["trails_checked"] == 1
        types = {f["type"] for f in report["findings"]}
        assert types == {
            "aws_s3_public_access_block_incomplete",
            "aws_s3_bucket_policy_missing_ssl_only_deny",
            "aws_cloudtrail_not_multi_region",
            "aws_cloudtrail_log_validation_disabled",
        }
        assert report["score"] == 38
        assert report["grade"] == "F"
