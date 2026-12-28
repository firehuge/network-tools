import json

import pytest

from app.p4.sbom import (
    audit_aws_ecs_sfn_kinesis_server_posture,
    audit_nodejs_server_fleet_lifecycle,
    fetch_nodejs_release_schedule,
)


def test_live_nodejs_release_schedule():
    res = fetch_nodejs_release_schedule()
    assert res["schema"] == "mmit.server.nodejs_release_schedule.v1"
    assert res["line_count"] >= 20
    assert "v22" in res["lines"]
    assert res["lines"]["v22"]["lts"]


def test_nodejs_server_fleet_lifecycle_scoring():
    lines = {
        "v18": {"line": "v18", "start": "2022-04-19", "lts": "2022-10-25", "maintenance": "2023-10-18", "end": "2025-04-30"},
        "v22": {"line": "v22", "start": "2024-04-24", "lts": "2024-10-29", "maintenance": "2025-10-21", "end": "2027-04-30"},
        "v24": {"line": "v24", "start": "2025-05-06", "lts": "2025-10-28", "maintenance": "2026-10-20", "end": "2028-04-30"},
        "v25": {"line": "v25", "start": "2025-10-15", "lts": "", "maintenance": "2026-04-01", "end": "2026-06-01"},
        "v26": {"line": "v26", "start": "2026-04-22", "lts": "2026-10-27", "maintenance": "2027-10-19", "end": "2029-04-30"},
        "v27": {"line": "v27", "start": "2026-10-14", "lts": "", "maintenance": "2027-04-01", "end": "2027-06-01"},
    }
    rep = audit_nodejs_server_fleet_lifecycle(
        [
            {"host": "192.0.2.10", "installed_version": "v26.1.0"},
            {"host": "192.0.2.11", "installed_version": "v22.14.0"},
            {"host": "192.0.2.12", "installed_version": "v27.0.1"},
            {"host": "192.0.2.13", "installed_version": "v18.20.4"},
            {"host": "192.0.2.14", "installed_version": "v99.0.0"},
        ],
        schedule_lines=lines,
        as_of_date="2026-12-28",
    )
    assert rep["schema"] == "mmit.server.nodejs_fleet_lifecycle.v1"
    assert rep["hosts_audited"] == 5
    types = {f["type"] for f in rep["findings"]}
    assert "eol_nodejs_release_line" in types
    assert "non_lts_nodejs_release_line" in types
    assert "maintenance_lts_nodejs_release_line" in types
    assert "unknown_nodejs_release_line" in types
    assert rep["score"] < 55


def test_moto_aws_ecs_sfn_kinesis_findings():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        iam = boto3.client("iam", region_name="us-east-1")
        ecs = boto3.client("ecs", region_name="us-east-1")
        sfn = boto3.client("stepfunctions", region_name="us-east-1")
        kin = boto3.client("kinesis", region_name="us-east-1")

        ecs.create_cluster(clusterName="srv-no-insights")
        trust = json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"}, "Action": "sts:AssumeRole"}],
        })
        role_arn = iam.create_role(RoleName="srv-sfn-role", AssumeRolePolicyDocument=trust)["Role"]["Arn"]
        sfn.create_state_machine(
            name="srv-unlogged-sm",
            definition=json.dumps({"StartAt": "Pass", "States": {"Pass": {"Type": "Pass", "End": True}}}),
            roleArn=role_arn,
        )
        kin.create_stream(StreamName="srv-plain-stream", ShardCount=1)

        rep = audit_aws_ecs_sfn_kinesis_server_posture(
            ecs_client=ecs,
            sfn_client=sfn,
            kinesis_client=kin,
            region="us-east-1",
        )
        assert rep["schema"] == "mmit.server.aws_ecs_sfn_kinesis_posture.v1"
        assert rep["clusters_checked"] == 1
        assert rep["state_machines_checked"] == 1
        assert rep["streams_checked"] == 1
        types = {f["type"] for f in rep["findings"]}
        assert "aws_ecs_cluster_container_insights_disabled" in types
        assert "aws_sfn_logging_disabled" in types
        assert "aws_sfn_xray_tracing_disabled" in types
        assert "aws_kinesis_stream_unencrypted" in types
        assert rep["score"] < 65


def test_moto_aws_ecs_sfn_kinesis_clean():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        iam = boto3.client("iam", region_name="us-east-1")
        ecs = boto3.client("ecs", region_name="us-east-1")
        sfn = boto3.client("stepfunctions", region_name="us-east-1")
        kin = boto3.client("kinesis", region_name="us-east-1")

        ecs.create_cluster(
            clusterName="srv-good-ecs",
            settings=[{"name": "containerInsights", "value": "enabled"}],
        )
        trust = json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"}, "Action": "sts:AssumeRole"}],
        })
        role_arn = iam.create_role(RoleName="srv-sfn-clean", AssumeRolePolicyDocument=trust)["Role"]["Arn"]
        sfn.create_state_machine(
            name="srv-clean-sm",
            definition=json.dumps({"StartAt": "Pass", "States": {"Pass": {"Type": "Pass", "End": True}}}),
            roleArn=role_arn,
            loggingConfiguration={"level": "ALL", "includeExecutionData": False, "destinations": []},
            tracingConfiguration={"enabled": True},
        )
        kin.create_stream(StreamName="srv-kms-stream", ShardCount=1)
        kin.start_stream_encryption(
            StreamName="srv-kms-stream",
            EncryptionType="KMS",
            KeyId="alias/aws/kinesis",
        )

        rep = audit_aws_ecs_sfn_kinesis_server_posture(
            ecs_client=ecs,
            sfn_client=sfn,
            kinesis_client=kin,
            region="us-east-1",
        )
        assert rep["score"] == 100
        assert rep["grade"] == "A"
        assert rep["findings"] == []
