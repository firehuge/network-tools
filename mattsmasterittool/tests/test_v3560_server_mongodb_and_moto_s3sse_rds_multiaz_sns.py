"""v3560: Live zero-key MongoDB Server auditor + Moto AWS S3 KMS/RDS Multi-AZ/SNS KMS gate."""

import pytest

from app.p4.patching import (
    audit_aws_s3_sse_rds_multiaz_sns_kms_posture,
    audit_server_mongodb_instances_drift,
    fetch_mongodb_current_releases,
)


def test_mongodb_validation_rejects_bad_series():
    with pytest.raises(ValueError):
        fetch_mongodb_current_releases("../evil")
    with pytest.raises(ValueError):
        fetch_mongodb_current_releases("9.0.1")


def test_mongodb_live_zero_key_fetch_current():
    meta = fetch_mongodb_current_releases()
    assert meta["schema"] == "mmit.server.mongodb_release_metadata.v1"
    assert meta["latest_version"]
    assert meta["series"]
    assert meta["download_count"] >= 1


def test_mongodb_instances_drift_scoring():
    upstream = {
        "9.0": {"latest_version": "9.0.9"},
    }
    res = audit_server_mongodb_instances_drift(
        [
            {"host": "192.0.2.190", "version": "9.0.9"},
            {"host": "192.0.2.191", "version": "9.0.3"},
            {"host": "192.0.2.192", "version": "5.0.28"},
        ],
        upstream,
    )
    assert res["schema"] == "mmit.server.mongodb_instances_drift.v1"
    assert res["hosts_audited"] == 3
    types = {f["type"] for f in res["findings"]}
    assert types == {
        "patch_mongodb_version_drift",
        "mongodb_series_eol_or_missing",
    }


def test_moto_aws_s3_sse_rds_multiaz_sns_kms_live_sim():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        s3 = boto3.client("s3", region_name="us-east-1")
        rds = boto3.client("rds", region_name="us-east-1")
        sns = boto3.client("sns", region_name="us-east-1")

        # 1 S3 bucket without KMS default encryption
        s3.create_bucket(Bucket="mmit-sim-nokms-bkt")

        # 1 RDS instance with MultiAZ=False
        rds.create_db_instance(
            DBInstanceIdentifier="mmit-sim-singleaz-db",
            DBInstanceClass="db.t3.micro",
            Engine="postgres",
            MasterUsername="simadmin",
            MasterUserPassword="SimPassword1234",
            MultiAZ=False,
        )

        # 1 SNS topic without KmsMasterKeyId
        sns.create_topic(Name="mmit-sim-plain-topic")

        report = audit_aws_s3_sse_rds_multiaz_sns_kms_posture(
            s3_client=s3,
            rds_client=rds,
            sns_client=sns,
            region="us-east-1",
        )
        assert report["schema"] == "mmit.server.aws_s3_sse_rds_multiaz_sns_kms_posture.v1"
        assert report["buckets_checked"] == 1
        assert report["dbs_checked"] == 1
        assert report["topics_checked"] == 1
        types = {f["type"] for f in report["findings"]}
        assert types == {
            "aws_s3_bucket_missing_kms_default_encryption",
            "aws_rds_multi_az_ha_disabled",
            "aws_sns_topic_missing_kms_encryption",
        }
        assert report["score"] == 56
        assert report["grade"] == "F"
