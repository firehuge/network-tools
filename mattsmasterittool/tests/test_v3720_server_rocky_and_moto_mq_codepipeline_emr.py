import json

import pytest

from app.p4.patching import (
    audit_aws_mq_codepipeline_emr_posture,
    audit_rocky_linux_server_fleet_lifecycle,
    fetch_rocky_linux_release_lifecycle,
)


def _pipeline_def(name: str, role_arn: str, encrypted: bool) -> dict:
    store = {"type": "S3", "location": "srv-cp-bkt"}
    if encrypted:
        store["encryptionKey"] = {
            "id": "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012",
            "type": "KMS",
        }
    return {
        "name": name,
        "roleArn": role_arn,
        "artifactStore": store,
        "stages": [
            {
                "name": "Source",
                "actions": [{
                    "name": "Src",
                    "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"},
                    "outputArtifacts": [{"name": "SrcOut"}],
                    "configuration": {"S3Bucket": "srv-src", "S3ObjectKey": "app.zip"},
                }],
            },
            {
                "name": "Deploy",
                "actions": [{
                    "name": "Dep",
                    "actionTypeId": {"category": "Deploy", "owner": "AWS", "provider": "S3", "version": "1"},
                    "inputArtifacts": [{"name": "SrcOut"}],
                    "configuration": {"BucketName": "srv-dst"},
                }],
            },
        ],
    }


def test_live_rocky_linux_release_lifecycle():
    res = fetch_rocky_linux_release_lifecycle()
    assert res["schema"] == "mmit.server.rocky_linux_release_lifecycle.v1"
    assert res["cycle_count"] >= 2
    assert "9" in res["by_cycle"]


def test_rocky_linux_server_fleet_lifecycle_scoring():
    by_cycle = {
        "10": {"cycle": "10", "eol": "2035-05-31", "eol_flag": False, "latest": "10.3"},
        "9": {"cycle": "9", "eol": "2032-05-31", "eol_flag": False, "latest": "9.9"},
        "7": {"cycle": "7", "eol": "2024-06-30", "eol_flag": False, "latest": "7.9"},
    }
    rep = audit_rocky_linux_server_fleet_lifecycle(
        [
            {"host": "192.0.2.10", "installed_version": "9.9"},
            {"host": "192.0.2.11", "installed_version": "9.5"},
            {"host": "192.0.2.12", "installed_version": "7.9"},
            {"host": "192.0.2.13", "installed_version": "6.10"},
        ],
        by_cycle=by_cycle,
        as_of_date="2026-12-28",
    )
    assert rep["schema"] == "mmit.server.rocky_linux_fleet_lifecycle.v1"
    assert rep["hosts_audited"] == 4
    types = {f["type"] for f in rep["findings"]}
    assert "rocky_minor_release_drift" in types
    assert "rocky_eol_release" in types
    assert "rocky_eol_or_unknown_cycle" in types
    assert rep["grade"] == "F"


def test_moto_aws_mq_codepipeline_emr_findings():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        iam = boto3.client("iam", region_name="us-east-1")
        role_arn = iam.create_role(
            RoleName="srv-cp-role",
            AssumeRolePolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Principal": {"Service": "codepipeline.amazonaws.com"}, "Action": "sts:AssumeRole"}],
            }),
        )["Role"]["Arn"]
        mq = boto3.client("mq", region_name="us-east-1")
        cp = boto3.client("codepipeline", region_name="us-east-1")
        emr = boto3.client("emr", region_name="us-east-1")

        mq.create_broker(
            BrokerName="srv-mq-open",
            DeploymentMode="SINGLE_INSTANCE",
            EngineType="ACTIVEMQ",
            EngineVersion="5.17.6",
            HostInstanceType="mq.t3.micro",
            PubliclyAccessible=True,
            AutoMinorVersionUpgrade=False,
            Users=[{"Username": "ops", "Password": "Str0ngPassword!2026"}],
        )
        cp.create_pipeline(pipeline=_pipeline_def("srv-cp-open", role_arn, encrypted=False))
        emr.run_job_flow(
            Name="srv-emr-open",
            Instances={"MasterInstanceType": "m5.xlarge", "SlaveInstanceType": "m5.xlarge", "InstanceCount": 2},
            ReleaseLabel="emr-6.15.0",
        )

        rep = audit_aws_mq_codepipeline_emr_posture(
            mq_client=mq,
            codepipeline_client=cp,
            emr_client=emr,
            region="us-east-1",
        )
        assert rep["schema"] == "mmit.server.aws_mq_codepipeline_emr_posture.v1"
        assert rep["brokers_checked"] == 1
        assert rep["pipelines_checked"] == 1
        assert rep["emr_clusters_checked"] == 1
        types = {f["type"] for f in rep["findings"]}
        assert "aws_mq_broker_publicly_accessible" in types
        assert "aws_mq_auto_minor_upgrade_disabled" in types
        assert "aws_mq_audit_or_general_logs_disabled" in types
        assert "aws_codepipeline_artifact_store_no_kms" in types
        assert "aws_emr_missing_security_configuration" in types
        assert "aws_emr_missing_s3_log_uri" in types
        assert rep["score"] < 20


def test_moto_aws_mq_codepipeline_emr_clean():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        iam = boto3.client("iam", region_name="us-east-1")
        role_arn = iam.create_role(
            RoleName="srv-cp-role",
            AssumeRolePolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Principal": {"Service": "codepipeline.amazonaws.com"}, "Action": "sts:AssumeRole"}],
            }),
        )["Role"]["Arn"]
        mq = boto3.client("mq", region_name="us-east-1")
        cp = boto3.client("codepipeline", region_name="us-east-1")
        emr = boto3.client("emr", region_name="us-east-1")

        mq.create_broker(
            BrokerName="srv-mq-hardened",
            DeploymentMode="ACTIVE_STANDBY_MULTI_AZ",
            EngineType="ACTIVEMQ",
            EngineVersion="5.17.6",
            HostInstanceType="mq.t3.micro",
            PubliclyAccessible=False,
            AutoMinorVersionUpgrade=True,
            Logs={"General": True, "Audit": True},
            Users=[{"Username": "ops", "Password": "Str0ngPassword!2026"}],
        )
        cp.create_pipeline(pipeline=_pipeline_def("srv-cp-hardened", role_arn, encrypted=True))
        emr.run_job_flow(
            Name="srv-emr-hardened",
            Instances={"MasterInstanceType": "m5.xlarge", "SlaveInstanceType": "m5.xlarge", "InstanceCount": 2},
            ReleaseLabel="emr-6.15.0",
            SecurityConfiguration="srv-emr-sec-cfg",
            LogUri="s3://srv-emr-logs/",
        )

        rep = audit_aws_mq_codepipeline_emr_posture(
            mq_client=mq,
            codepipeline_client=cp,
            emr_client=emr,
            region="us-east-1",
        )
        assert rep["score"] == 100
        assert rep["grade"] == "A"
        assert rep["findings"] == []
