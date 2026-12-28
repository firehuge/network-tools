import json

import pytest

from app.p4.patching import (
    audit_aws_backup_codebuild_eventbridge_posture,
    audit_grafana_server_fleet_drift,
    fetch_grafana_server_releases,
)


def test_live_grafana_server_releases():
    res = fetch_grafana_server_releases()
    assert res["schema"] == "mmit.server.grafana_releases.v1"
    assert res["total_items"] >= 100
    assert res["latest_stable"] and res["latest_stable"].count(".") == 2
    assert res["series_count"] >= 20


def test_grafana_server_fleet_drift_scoring():
    latest_by_series = {
        "13.4": {"series": "13.4", "version": "13.4.5"},
        "13.3": {"series": "13.3", "version": "13.3.2"},
    }
    rep = audit_grafana_server_fleet_drift(
        [
            {"host": "192.0.2.10", "installed_version": "13.4.5"},
            {"host": "192.0.2.11", "installed_version": "13.4.1"},
            {"host": "192.0.2.12", "installed_version": "13.3.2"},
            {"host": "192.0.2.13", "installed_version": "12.2.0"},
            {"host": "192.0.2.14", "installed_version": "10.4.0"},
        ],
        latest_stable="13.4.5",
        latest_by_series=latest_by_series,
    )
    assert rep["schema"] == "mmit.server.grafana_fleet_drift.v1"
    assert rep["hosts_audited"] == 5
    types = {f["type"] for f in rep["findings"]}
    assert "eol_grafana_major_version" in types
    assert "major_grafana_version_drift" in types
    assert "grafana_series_patch_drift" in types
    assert "grafana_minor_series_behind" in types
    assert rep["score"] < 40


def test_moto_aws_backup_codebuild_eventbridge_findings():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        iam = boto3.client("iam", region_name="us-east-1")
        bak = boto3.client("backup", region_name="us-east-1")
        cb = boto3.client("codebuild", region_name="us-east-1")
        ev = boto3.client("events", region_name="us-east-1")

        bak.create_backup_vault(BackupVaultName="srv-open-vault")
        trust = json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"}, "Action": "sts:AssumeRole"}],
        })
        role_arn = iam.create_role(RoleName="srv-cb-role", AssumeRolePolicyDocument=trust)["Role"]["Arn"]
        cb.create_project(
            name="srv-priv-build",
            source={"type": "GITHUB", "location": "https://github.com/example/srv-repo"},
            artifacts={"type": "NO_ARTIFACTS"},
            environment={
                "type": "LINUX_CONTAINER",
                "image": "aws/codebuild/standard:7.0",
                "computeType": "BUILD_GENERAL1_SMALL",
                "privilegedMode": True,
            },
            serviceRole=role_arn,
            logsConfig={"cloudWatchLogs": {"status": "DISABLED"}},
        )
        ev.create_event_bus(Name="srv-open-bus")
        ev.put_permission(
            EventBusName="srv-open-bus",
            Action="events:PutEvents",
            Principal="*",
            StatementId="allow-world",
        )

        rep = audit_aws_backup_codebuild_eventbridge_posture(
            backup_client=bak,
            codebuild_client=cb,
            events_client=ev,
            region="us-east-1",
        )
        assert rep["schema"] == "mmit.server.aws_backup_cb_events_posture.v1"
        assert rep["vaults_checked"] >= 1
        assert rep["projects_checked"] == 1
        assert rep["buses_checked"] >= 1
        types = {f["type"] for f in rep["findings"]}
        assert "aws_backup_vault_unlocked" in types
        assert "aws_codebuild_privileged_mode_enabled" in types
        assert "aws_codebuild_logs_disabled" in types
        assert "aws_eventbridge_bus_public_wildcard_policy" in types
        assert rep["grade"] == "F"


def test_moto_aws_backup_codebuild_eventbridge_clean():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        iam = boto3.client("iam", region_name="us-east-1")
        kms = boto3.client("kms", region_name="us-east-1")
        bak = boto3.client("backup", region_name="us-east-1")
        cb = boto3.client("codebuild", region_name="us-east-1")
        ev = boto3.client("events", region_name="us-east-1")

        key_arn = kms.create_key(Description="srv-bak-key")["KeyMetadata"]["Arn"]
        bak.create_backup_vault(BackupVaultName="srv-locked-vault", EncryptionKeyArn=key_arn)
        bak.put_backup_vault_lock_configuration(BackupVaultName="srv-locked-vault", MinRetentionDays=7)
        trust = json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"}, "Action": "sts:AssumeRole"}],
        })
        role_arn = iam.create_role(RoleName="srv-cb-clean", AssumeRolePolicyDocument=trust)["Role"]["Arn"]
        cb.create_project(
            name="srv-clean-build",
            source={"type": "GITHUB", "location": "https://github.com/example/srv-repo"},
            artifacts={"type": "NO_ARTIFACTS"},
            environment={
                "type": "LINUX_CONTAINER",
                "image": "aws/codebuild/standard:7.0",
                "computeType": "BUILD_GENERAL1_SMALL",
                "privilegedMode": False,
            },
            serviceRole=role_arn,
            logsConfig={"cloudWatchLogs": {"status": "ENABLED", "groupName": "/cb/srv"}},
        )
        ev.create_event_bus(Name="srv-clean-bus")

        rep = audit_aws_backup_codebuild_eventbridge_posture(
            backup_client=bak,
            codebuild_client=cb,
            events_client=ev,
            region="us-east-1",
        )
        assert rep["score"] == 100
        assert rep["grade"] == "A"
        assert rep["findings"] == []
