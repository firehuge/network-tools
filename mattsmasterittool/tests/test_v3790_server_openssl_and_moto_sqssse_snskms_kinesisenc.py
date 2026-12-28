import pytest

from app.p4.sbom import (
    audit_aws_sqssse_snskms_kinesisenc_posture,
    audit_openssl_server_fleet_lifecycle,
    fetch_openssl_release_lifecycle,
)


def test_live_openssl_release_lifecycle():
    res = fetch_openssl_release_lifecycle()
    assert res["schema"] == "mmit.server.openssl_release_lifecycle.v1"
    assert res["cycle_count"] >= 5


def test_openssl_fleet_lifecycle_scoring():
    by_cycle = {
        "3.5": {"cycle": "3.5", "eol": "2030-04-08", "eol_flag": False, "latest": "3.5.10", "lts": True},
        "4.0": {"cycle": "4.0", "eol": "2027-05-14", "eol_flag": False, "latest": "4.0.4", "lts": False},
        "3.3": {"cycle": "3.3", "eol": "2026-04-09", "eol_flag": False, "latest": "3.3.7", "lts": False},
    }
    rep = audit_openssl_server_fleet_lifecycle(
        [
            {"host": "192.0.2.50", "installed_version": "3.5.10"},
            {"host": "192.0.2.51", "installed_version": "3.5.1"},
            {"host": "192.0.2.52", "installed_version": "4.0.4"},
            {"host": "192.0.2.53", "installed_version": "3.3.7"},
            {"host": "192.0.2.54", "installed_version": "1.1.1w"},
        ],
        by_cycle=by_cycle,
        as_of_date="2026-12-28",
    )
    types = {f["type"] for f in rep["findings"]}
    assert types == {"openssl_patch_drift", "openssl_non_lts_branch", "openssl_eol_branch", "openssl_eol_or_unknown_cycle"}
    assert rep["score"] == 100 - 60 - 18 - 3


def test_moto_aws_sqssse_snskms_kinesisenc_findings():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        sqs = boto3.client("sqs", region_name="us-east-1")
        sns = boto3.client("sns", region_name="us-east-1")
        kin = boto3.client("kinesis", region_name="us-east-1")
        sqs.create_queue(QueueName="srv-plain-q", Attributes={"SqsManagedSseEnabled": "false"})
        sns.create_topic(Name="srv-plain-topic")
        kin.create_stream(StreamName="srv-plain-stream", ShardCount=1)

        rep = audit_aws_sqssse_snskms_kinesisenc_posture(sqs_client=sqs, sns_client=sns, kinesis_client=kin)
        assert rep["schema"] == "mmit.server.aws_sqssse_snskms_kinesisenc_posture.v1"
        assert (rep["queues_checked"], rep["topics_checked"], rep["streams_checked"]) == (1, 1, 1)
        types = {f["type"] for f in rep["findings"]}
        assert types == {"aws_sqs_queue_unencrypted", "aws_sns_topic_not_kms_encrypted", "aws_kinesis_stream_unencrypted"}
        assert rep["score"] == 100 - 36 - 8


def test_moto_aws_sqssse_snskms_kinesisenc_clean():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        sqs = boto3.client("sqs", region_name="us-east-1")
        sns = boto3.client("sns", region_name="us-east-1")
        kin = boto3.client("kinesis", region_name="us-east-1")
        sqs.create_queue(QueueName="srv-kms-q", Attributes={"KmsMasterKeyId": "alias/aws/sqs"})
        sns.create_topic(Name="srv-kms-topic", Attributes={"KmsMasterKeyId": "alias/aws/sns"})
        kin.create_stream(StreamName="srv-kms-stream", ShardCount=1)
        kin.start_stream_encryption(StreamName="srv-kms-stream", EncryptionType="KMS", KeyId="alias/aws/kinesis")

        rep = audit_aws_sqssse_snskms_kinesisenc_posture(sqs_client=sqs, sns_client=sns, kinesis_client=kin)
        assert rep["findings"] == []
        assert rep["grade"] == "A"
