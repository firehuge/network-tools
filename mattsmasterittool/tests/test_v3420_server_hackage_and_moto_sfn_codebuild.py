"""v3420: Live zero-key Hackage auditor + Moto AWS Step Functions/CodeBuild CI/CD posture gate."""

import pytest

from app.p4.patching import (
    audit_aws_sfn_and_codebuild_server_posture,
    audit_server_hackage_packages_drift,
    fetch_hackage_package_versions,
)


def test_hackage_validation_rejects_bad_names():
    with pytest.raises(ValueError):
        fetch_hackage_package_versions("../etc/passwd")
    with pytest.raises(ValueError):
        fetch_hackage_package_versions("aeson/../../evil")


def test_hackage_live_zero_key_fetch_aeson():
    meta = fetch_hackage_package_versions("aeson")
    assert meta["schema"] == "mmit.server.hackage_metadata.v1"
    assert meta["package"] == "aeson"
    assert meta["latest_version"]
    assert meta["normal_count"] >= 20
    assert isinstance(meta["deprecated_versions"], list)


def test_hackage_drift_scoring():
    upstream = {
        "aeson": {
            "latest_version": "2.3.3.0",
            "deprecated_versions": ["0.10.0.0"],
        }
    }
    res = audit_server_hackage_packages_drift(
        [
            {"host": "192.0.2.60", "package": "aeson", "version": "2.3.3.0"},
            {"host": "192.0.2.61", "package": "aeson", "version": "0.10.0.0"},
            {"host": "192.0.2.62", "package": "aeson", "version": "2.2.0.0"},
            {"host": "192.0.2.63", "package": "missing-pkg", "version": "1.0.0"},
        ],
        upstream,
    )
    assert res["schema"] == "mmit.server.hackage_drift.v1"
    assert res["packages_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert {
        "hackage_deprecated_version_installed",
        "major_hackage_package_drift",
        "minor_or_patch_hackage_package_drift",
        "hackage_metadata_missing",
    }.issubset(types)


def test_moto_aws_sfn_and_codebuild_live_sim():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        iam = boto3.client("iam", region_name="us-east-1")
        role_arn = iam.create_role(
            RoleName="sim-orch-role",
            AssumeRolePolicyDocument='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"states.amazonaws.com"},"Action":"sts:AssumeRole"}]}',
        )["Role"]["Arn"]
        kms = boto3.client("kms", region_name="us-east-1")
        key_arn = kms.create_key(Description="sim-cb-key")["KeyMetadata"]["Arn"]

        sfn = boto3.client("stepfunctions", region_name="us-east-1")
        defn = '{"StartAt":"Done","States":{"Done":{"Type":"Pass","End":true}}}'
        sfn.create_state_machine(name="srv-sm-plain", definition=defn, roleArn=role_arn)
        sfn.create_state_machine(
            name="srv-sm-hardened",
            definition=defn,
            roleArn=role_arn,
            loggingConfiguration={"level": "ALL", "includeExecutionData": True},
            tracingConfiguration={"enabled": True},
        )

        cb = boto3.client("codebuild", region_name="us-east-1")
        cb.create_project(
            name="srv-cb-priv",
            source={"type": "GITHUB", "location": "https://github.com/example/sim-repo.git", "buildspec": "version: 0.2"},
            artifacts={"type": "NO_ARTIFACTS"},
            environment={
                "type": "LINUX_CONTAINER",
                "image": "aws/codebuild/standard:7.0",
                "computeType": "BUILD_GENERAL1_SMALL",
                "privilegedMode": True,
            },
            serviceRole=role_arn,
        )
        cb.create_project(
            name="srv-cb-hardened",
            source={"type": "GITHUB", "location": "https://github.com/example/sim-repo.git", "buildspec": "version: 0.2"},
            artifacts={"type": "NO_ARTIFACTS"},
            environment={
                "type": "LINUX_CONTAINER",
                "image": "aws/codebuild/standard:7.0",
                "computeType": "BUILD_GENERAL1_SMALL",
                "privilegedMode": False,
            },
            encryptionKey=key_arn,
            serviceRole=role_arn,
        )

        report = audit_aws_sfn_and_codebuild_server_posture(
            sfn_client=sfn,
            codebuild_client=cb,
            region="us-east-1",
        )
        assert report["schema"] == "mmit.server.aws_sfn_codebuild_posture.v1"
        assert report["machines_checked"] == 2
        assert report["projects_checked"] == 2
        types = {f["type"] for f in report["findings"]}
        assert {
            "aws_sfn_logging_disabled",
            "aws_sfn_xray_tracing_disabled",
            "aws_codebuild_privileged_mode_enabled",
        }.issubset(types)
        assert report["score"] <= 66
