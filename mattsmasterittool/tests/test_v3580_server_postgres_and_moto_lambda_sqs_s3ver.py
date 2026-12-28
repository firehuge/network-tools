import io
import json
import zipfile

import pytest

from app.p4.patching import (
    audit_aws_lambda_sqs_s3_versioning_posture,
    audit_postgresql_server_fleet_lifecycle,
    fetch_postgresql_versions_lifecycle,
)


def _dummy_lambda_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", "def handler(event, ctx):\n    return 200\n")
    return buf.getvalue()


def test_live_postgresql_versions_lifecycle():
    res = fetch_postgresql_versions_lifecycle()
    assert res["schema"] == "mmit.server.postgresql_versions_lifecycle.v1"
    assert res["total_majors"] >= 20
    assert res["current_major"]
    assert len(res["supported_majors"]) >= 3
    cur = res["by_major"][res["current_major"]]
    assert cur["supported"] is True
    assert cur["current"] is True


def test_postgresql_server_fleet_lifecycle_scoring():
    lifecycle = {
        "13": {"major": "13", "latest_minor": "23", "latest_version": "13.23", "supported": False, "eol_date": "2025-11-13"},
        "17": {"major": "17", "latest_minor": "6", "latest_version": "17.6", "supported": True, "eol_date": "2029-11-08"},
    }
    rep = audit_postgresql_server_fleet_lifecycle(
        [
            {"host": "192.0.2.10", "installed_version": "17.6"},
            {"host": "192.0.2.11", "installed_version": "17.2"},
            {"host": "192.0.2.12", "installed_version": "13.18"},
            {"host": "192.0.2.13", "installed_version": "99.1"},
        ],
        lifecycle_by_major=lifecycle,
    )
    assert rep["schema"] == "mmit.server.postgresql_fleet_lifecycle.v1"
    assert rep["hosts_audited"] == 4
    types = {f["type"] for f in rep["findings"]}
    assert "eol_postgresql_major_branch" in types
    assert "postgresql_minor_patch_drift" in types
    assert "unknown_postgresql_major_branch" in types
    assert rep["score"] < 50


def test_moto_aws_lambda_sqs_s3_versioning_findings():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        iam = boto3.client("iam", region_name="us-east-1")
        lam = boto3.client("lambda", region_name="us-east-1")
        sqs = boto3.client("sqs", region_name="us-east-1")
        s3 = boto3.client("s3", region_name="us-east-1")

        trust = json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}],
        })
        role_arn = iam.create_role(RoleName="srv-lam-role", AssumeRolePolicyDocument=trust)["Role"]["Arn"]
        lam.create_function(
            FunctionName="srv-legacy-fn",
            Runtime="python3.9",
            Role=role_arn,
            Handler="index.handler",
            Code={"ZipFile": _dummy_lambda_zip()},
        )
        lam.add_permission(
            FunctionName="srv-legacy-fn",
            StatementId="pub-open",
            Action="lambda:InvokeFunction",
            Principal="*",
        )
        sqs.create_queue(QueueName="srv-plain-q", Attributes={"SqsManagedSseEnabled": "false"})
        s3.create_bucket(Bucket="srv-nover-bucket")

        rep = audit_aws_lambda_sqs_s3_versioning_posture(
            lambda_client=lam,
            sqs_client=sqs,
            s3_client=s3,
            region="us-east-1",
        )
        assert rep["schema"] == "mmit.server.aws_lambda_sqs_s3_ver_posture.v1"
        assert rep["functions_checked"] == 1
        assert rep["queues_checked"] == 1
        assert rep["buckets_checked"] == 1
        types = {f["type"] for f in rep["findings"]}
        assert "aws_lambda_runtime_eol" in types
        assert "aws_lambda_policy_public_wildcard" in types
        assert "aws_sqs_queue_unencrypted" in types
        assert "aws_s3_bucket_versioning_disabled" in types
        assert rep["grade"] == "F"


def test_moto_aws_lambda_sqs_s3_versioning_clean():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        iam = boto3.client("iam", region_name="us-east-1")
        lam = boto3.client("lambda", region_name="us-east-1")
        sqs = boto3.client("sqs", region_name="us-east-1")
        s3 = boto3.client("s3", region_name="us-east-1")

        trust = json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}],
        })
        role_arn = iam.create_role(RoleName="srv-lam-clean", AssumeRolePolicyDocument=trust)["Role"]["Arn"]
        lam.create_function(
            FunctionName="srv-modern-fn",
            Runtime="python3.12",
            Role=role_arn,
            Handler="index.handler",
            Code={"ZipFile": _dummy_lambda_zip()},
        )
        sqs.create_queue(QueueName="srv-enc-q", Attributes={"KmsMasterKeyId": "alias/aws/sqs"})
        s3.create_bucket(Bucket="srv-ver-bucket")
        s3.put_bucket_versioning(Bucket="srv-ver-bucket", VersioningConfiguration={"Status": "Enabled"})

        rep = audit_aws_lambda_sqs_s3_versioning_posture(
            lambda_client=lam,
            sqs_client=sqs,
            s3_client=s3,
            region="us-east-1",
        )
        assert rep["score"] == 100
        assert rep["grade"] == "A"
        assert rep["findings"] == []
