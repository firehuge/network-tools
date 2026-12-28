"""v3390: Live zero-key Jenkins Plugins Registry auditor + Moto AWS Lambda/ECR/SQS posture gate."""

import io
import zipfile

import pytest

from app.p4.sbom import (
    audit_aws_lambda_ecr_sqs_server_posture,
    audit_server_jenkins_plugins_drift,
    fetch_jenkins_plugin_metadata,
)


def test_jenkins_plugin_validation_rejects_bad_names():
    with pytest.raises(ValueError):
        fetch_jenkins_plugin_metadata("../etc/passwd")
    with pytest.raises(ValueError):
        fetch_jenkins_plugin_metadata("git/../../evil")


def test_jenkins_plugin_live_zero_key_fetch_git():
    meta = fetch_jenkins_plugin_metadata("git")
    assert meta["schema"] == "mmit.server.jenkins_plugin_metadata.v1"
    assert meta["name"] == "git"
    assert meta["latest_version"]
    assert meta["required_core"]
    assert isinstance(meta["security_warnings"], list)


def test_jenkins_plugins_drift_and_advisory_scoring():
    upstream = {
        "git": {
            "latest_version": "5.11.1",
            "security_warnings": [
                {"id": "SECURITY-3675", "active": False, "last_versions": ["5.11.0"]},
            ],
        },
        "legacy-plugin": {
            "latest_version": "2.0.0",
            "security_warnings": [
                {"id": "SECURITY-9999", "active": True, "last_versions": []},
            ],
        },
    }
    res = audit_server_jenkins_plugins_drift(
        [
            {"host": "192.0.2.30", "plugin": "git", "version": "5.11.1"},
            {"host": "192.0.2.31", "plugin": "git", "version": "5.11.0"},
            {"host": "192.0.2.32", "plugin": "legacy-plugin", "version": "1.0.0"},
            {"host": "192.0.2.33", "plugin": "unknown-plugin", "version": "0.1.0"},
        ],
        upstream,
    )
    assert res["schema"] == "mmit.server.jenkins_plugins_drift.v1"
    assert res["plugins_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert {
        "jenkins_plugin_vulnerable_version",
        "minor_or_patch_jenkins_plugin_drift",
        "jenkins_plugin_active_security_advisory",
        "major_jenkins_plugin_drift",
        "jenkins_plugin_metadata_missing",
    }.issubset(types)


def test_moto_aws_lambda_ecr_sqs_live_sim():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", "def handler(event, context):\n    return {'ok': True}\n")
    zip_bytes = buf.getvalue()

    with moto.mock_aws():
        iam = boto3.client("iam", region_name="us-east-1")
        role_arn = iam.create_role(
            RoleName="sim-lambda-role",
            AssumeRolePolicyDocument='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}',
        )["Role"]["Arn"]

        lam = boto3.client("lambda", region_name="us-east-1")
        lam.create_function(
            FunctionName="srv-fn-legacy",
            Runtime="python3.8",
            Role=role_arn,
            Handler="index.handler",
            Code={"ZipFile": zip_bytes},
            TracingConfig={"Mode": "PassThrough"},
        )
        lam.create_function(
            FunctionName="srv-fn-hardened",
            Runtime="python3.12",
            Role=role_arn,
            Handler="index.handler",
            Code={"ZipFile": zip_bytes},
            TracingConfig={"Mode": "Active"},
        )

        ecr = boto3.client("ecr", region_name="us-east-1")
        ecr.create_repository(
            repositoryName="srv-repo-unhardened",
            imageTagMutability="MUTABLE",
            imageScanningConfiguration={"scanOnPush": False},
        )
        ecr.create_repository(
            repositoryName="srv-repo-hardened",
            imageTagMutability="IMMUTABLE",
            imageScanningConfiguration={"scanOnPush": True},
        )

        sqs = boto3.client("sqs", region_name="us-east-1")
        sqs.create_queue(QueueName="srv-q-plain", Attributes={"SqsManagedSseEnabled": "false"})
        sqs.create_queue(QueueName="srv-q-encrypted", Attributes={"SqsManagedSseEnabled": "true"})

        report = audit_aws_lambda_ecr_sqs_server_posture(
            lambda_client=lam,
            ecr_client=ecr,
            sqs_client=sqs,
            region="us-east-1",
        )
        assert report["schema"] == "mmit.server.aws_lambda_ecr_sqs_posture.v1"
        assert report["lambdas_checked"] == 2
        assert report["repos_checked"] == 2
        assert report["queues_checked"] == 2
        types = {f["type"] for f in report["findings"]}
        assert types == {
            "aws_lambda_deprecated_runtime",
            "aws_lambda_xray_tracing_disabled",
            "aws_ecr_scan_on_push_disabled",
            "aws_ecr_tag_mutability_enabled",
            "aws_sqs_queue_unencrypted",
        }
        assert report["score"] == 30
        assert report["grade"] == "F"
