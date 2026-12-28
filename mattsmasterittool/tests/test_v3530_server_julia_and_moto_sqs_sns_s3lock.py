"""v3530: Live zero-key Julia Runtime SHA-256 auditor + Moto AWS SQS/SNS Wildcard & S3 Object Lock gate."""

import json
import pytest

from app.p4.sbom import (
    audit_aws_sqs_sns_wildcard_and_s3_object_lock_posture,
    audit_server_julia_runtimes_drift,
    fetch_julia_runtime_release,
)


def test_julia_validation_rejects_unknown_target():
    with pytest.raises(ValueError):
        fetch_julia_runtime_release("../evil", "x86_64")
    with pytest.raises(ValueError):
        fetch_julia_runtime_release("linux", "sparc64")


def test_julia_live_zero_key_fetch_linux_x86_64():
    meta = fetch_julia_runtime_release("linux", "x86_64")
    assert meta["schema"] == "mmit.server.julia_release_metadata.v1"
    assert meta["target"] == "linux/x86_64"
    assert meta["latest_version"].startswith("1.")
    assert len(meta["sha256"]) == 64


def test_julia_runtimes_drift_scoring():
    upstream = {
        "linux/x86_64": {"latest_version": "1.13.5", "sha256": "e" * 64},
    }
    res = audit_server_julia_runtimes_drift(
        [
            {"host": "192.0.2.160", "target": "linux/x86_64", "version": "1.13.5", "sha256": "e" * 64},
            {"host": "192.0.2.161", "target": "linux/x86_64", "version": "1.13.5", "sha256": "f" * 64},
            {"host": "192.0.2.162", "target": "linux/x86_64", "version": "1.9.4"},
            {"host": "192.0.2.163", "target": "linux/aarch64", "version": "1.13.5"},
        ],
        upstream,
    )
    assert res["schema"] == "mmit.server.julia_runtimes_drift.v1"
    assert res["hosts_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert types == {
        "julia_runtime_sha256_mismatch",
        "major_julia_runtime_drift",
        "julia_release_metadata_missing",
    }


def test_moto_aws_sqs_sns_wildcard_and_s3_object_lock_live_sim():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        sqs = boto3.client("sqs", region_name="us-east-1")
        sns = boto3.client("sns", region_name="us-east-1")
        s3 = boto3.client("s3", region_name="us-east-1")

        # 1 SQS queue with unconditioned wildcard policy
        qurl = sqs.create_queue(QueueName="mmit-sim-open-q")["QueueUrl"]
        sqs.set_queue_attributes(
            QueueUrl=qurl,
            Attributes={
                "Policy": json.dumps({
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sqs:SendMessage", "Resource": "*"}],
                }),
            },
        )

        # 1 SNS topic with unconditioned wildcard policy
        tarn = sns.create_topic(Name="mmit-sim-open-topic")["TopicArn"]
        sns.set_topic_attributes(
            TopicArn=tarn,
            AttributeName="Policy",
            AttributeValue=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sns:Publish", "Resource": tarn}],
            }),
        )

        # 1 S3 bucket with Object Lock enabled + 1 without Object Lock
        s3.create_bucket(Bucket="mmit-sim-worm-bkt", ObjectLockEnabledForBucket=True)
        s3.create_bucket(Bucket="mmit-sim-plain-bkt")

        report = audit_aws_sqs_sns_wildcard_and_s3_object_lock_posture(
            sqs_client=sqs,
            sns_client=sns,
            s3_client=s3,
            region="us-east-1",
        )
        assert report["schema"] == "mmit.server.aws_sqs_sns_s3lock_posture.v1"
        assert report["queues_checked"] == 1
        assert report["topics_checked"] == 1
        assert report["buckets_checked"] == 2
        types = {f["type"] for f in report["findings"]}
        assert types == {
            "aws_sqs_queue_policy_wildcard_principal",
            "aws_sns_topic_policy_wildcard_principal",
            "aws_s3_object_lock_worm_disabled",
        }
        assert report["score"] == 32
        assert report["grade"] == "F"
