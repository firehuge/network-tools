"""v3540: Live zero-key Fedora CoreOS stream auditor + Moto AWS DynamoDB PITR/Lambda/ECR gate."""

import io
import json
import zipfile
import pytest

from app.p4.patching import (
    audit_aws_ddb_pitr_lambda_tracing_ecr_immutability_posture,
    audit_server_fedora_coreos_drift,
    fetch_fedora_coreos_stream,
)


def test_fcos_validation_rejects_unknown_stream_or_arch():
    with pytest.raises(ValueError):
        fetch_fedora_coreos_stream("../evil")
    with pytest.raises(ValueError):
        fetch_fedora_coreos_stream("stable", arch="riscv64")


def test_fcos_live_zero_key_fetch_stable_x86_64():
    meta = fetch_fedora_coreos_stream("stable", arch="x86_64")
    assert meta["schema"] == "mmit.server.fedora_coreos_stream.v1"
    assert meta["stream"] == "stable"
    assert meta["arch"] == "x86_64"
    assert meta["release"]
    assert len(meta["sha256"]) == 64


def test_fcos_stream_drift_scoring():
    upstream = {
        "stable/x86_64": {"release": "45.20261201.3.2", "sha256": "1" * 64},
    }
    res = audit_server_fedora_coreos_drift(
        [
            {"host": "192.0.2.170", "stream": "stable", "arch": "x86_64", "release": "45.20261201.3.2", "sha256": "1" * 64},
            {"host": "192.0.2.171", "stream": "stable", "arch": "x86_64", "release": "45.20261201.3.2", "sha256": "2" * 64},
            {"host": "192.0.2.172", "stream": "stable", "arch": "x86_64", "release": "43.20251001.3.0"},
            {"host": "192.0.2.173", "stream": "next", "arch": "x86_64", "release": "45.20261201.3.2"},
        ],
        upstream,
    )
    assert res["schema"] == "mmit.server.fedora_coreos_drift.v1"
    assert res["hosts_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert types == {
        "fedora_coreos_image_sha256_mismatch",
        "major_fedora_coreos_stream_drift",
        "fedora_coreos_stream_metadata_missing",
    }


def _tiny_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("handler.py", "def handler(event, ctx): return {'ok': True}\n")
    return buf.getvalue()


def test_moto_aws_ddb_pitr_lambda_tracing_ecr_live_sim():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ddb = boto3.client("dynamodb", region_name="us-east-1")
        lam = boto3.client("lambda", region_name="us-east-1")
        iam = boto3.client("iam", region_name="us-east-1")
        ecr = boto3.client("ecr", region_name="us-east-1")

        # 1 DynamoDB table without PITR
        ddb.create_table(
            TableName="mmit-sim-tbl",
            KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )

        # 1 Lambda function with PassThrough tracing
        role_arn = iam.create_role(
            RoleName="svc-ops-lam-role",
            AssumeRolePolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}],
            }),
        )["Role"]["Arn"]
        lam.create_function(
            FunctionName="mmit-sim-fn",
            Runtime="python3.12",
            Role=role_arn,
            Handler="handler.handler",
            Code={"ZipFile": _tiny_zip()},
            TracingConfig={"Mode": "PassThrough"},
        )

        # 1 ECR repository with MUTABLE tags and scanOnPush=False
        ecr.create_repository(
            repositoryName="mmit-sim-repo",
            imageTagMutability="MUTABLE",
            imageScanningConfiguration={"scanOnPush": False},
        )

        report = audit_aws_ddb_pitr_lambda_tracing_ecr_immutability_posture(
            dynamodb_client=ddb,
            lambda_client=lam,
            ecr_client=ecr,
            region="us-east-1",
        )
        assert report["schema"] == "mmit.server.aws_ddb_pitr_lambda_ecr_posture.v1"
        assert report["tables_checked"] == 1
        assert report["functions_checked"] == 1
        assert report["repos_checked"] == 1
        types = {f["type"] for f in report["findings"]}
        assert types == {
            "aws_dynamodb_pitr_disabled",
            "aws_lambda_xray_tracing_not_active",
            "aws_ecr_repository_tags_mutable",
            "aws_ecr_repository_scan_on_push_disabled",
        }
        assert report["score"] == 48
        assert report["grade"] == "F"
