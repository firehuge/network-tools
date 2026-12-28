import json

import pytest

from app.p4.patching import (
    audit_aws_guardduty_config_ecr_lifecycle_posture,
    audit_mariadb_server_fleet_lifecycle,
    fetch_mariadb_major_releases,
)


def test_live_mariadb_major_releases():
    res = fetch_mariadb_major_releases()
    assert res["schema"] == "mmit.server.mariadb_major_releases.v1"
    assert res["release_count"] >= 3
    assert len(res["lts_series"]) >= 1


def test_mariadb_server_fleet_lifecycle_scoring():
    by_series = {
        "12.3": {"release_id": "12.3", "release_status": "Stable", "release_support_type": "Long Term Support", "release_eol_date": "2029-06-12"},
        "13.1": {"release_id": "13.1", "release_status": "Stable", "release_support_type": "Rolling", "release_eol_date": ""},
        "13.3": {"release_id": "13.3", "release_status": "Preview", "release_support_type": "", "release_eol_date": ""},
        "10.5": {"release_id": "10.5", "release_status": "Stable", "release_support_type": "Long Term Support", "release_eol_date": "2025-06-24"},
    }
    rep = audit_mariadb_server_fleet_lifecycle(
        [
            {"host": "192.0.2.10", "installed_version": "12.3.1"},
            {"host": "192.0.2.11", "installed_version": "13.1.2"},
            {"host": "192.0.2.12", "installed_version": "13.3.0"},
            {"host": "192.0.2.13", "installed_version": "10.5.25"},
            {"host": "192.0.2.14", "installed_version": "10.3.39"},
        ],
        by_series=by_series,
        as_of_date="2026-12-28",
    )
    assert rep["schema"] == "mmit.server.mariadb_fleet_lifecycle.v1"
    assert rep["hosts_audited"] == 5
    types = {f["type"] for f in rep["findings"]}
    assert "eol_mariadb_series" in types
    assert "eol_or_unsupported_mariadb_series" in types
    assert "prerelease_mariadb_in_production" in types
    assert "non_lts_rolling_mariadb_series" in types
    assert rep["grade"] == "F"


def test_moto_aws_guardduty_config_ecr_findings():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        gd = boto3.client("guardduty", region_name="us-east-1")
        cfg = boto3.client("config", region_name="us-east-1")
        ecr = boto3.client("ecr", region_name="us-east-1")

        ecr.create_repository(repositoryName="srv-no-lp-repo")

        rep = audit_aws_guardduty_config_ecr_lifecycle_posture(
            guardduty_client=gd,
            config_client=cfg,
            ecr_client=ecr,
            region="us-east-1",
        )
        assert rep["schema"] == "mmit.server.aws_guardduty_config_ecr_lp_posture.v1"
        assert rep["detectors_checked"] == 0
        assert rep["recorders_checked"] == 0
        assert rep["repos_checked"] == 1
        types = {f["type"] for f in rep["findings"]}
        assert "aws_guardduty_not_enabled" in types
        assert "aws_config_recorder_missing" in types
        assert "aws_ecr_repo_missing_lifecycle_policy" in types
        assert rep["score"] < 55


def test_moto_aws_guardduty_config_ecr_clean():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        gd = boto3.client("guardduty", region_name="us-east-1")
        cfg = boto3.client("config", region_name="us-east-1")
        ecr = boto3.client("ecr", region_name="us-east-1")
        s3 = boto3.client("s3", region_name="us-east-1")

        gd.create_detector(Enable=True, FindingPublishingFrequency="FIFTEEN_MINUTES")
        s3.create_bucket(Bucket="srv-cfg-bucket")
        cfg.put_configuration_recorder(
            ConfigurationRecorder={
                "name": "srv-rec",
                "roleARN": "arn:aws:iam::123456789012:role/srv-cfg-role",
                "recordingGroup": {"allSupported": True},
            }
        )
        cfg.put_delivery_channel(
            DeliveryChannel={"name": "srv-dc", "s3BucketName": "srv-cfg-bucket"}
        )
        cfg.start_configuration_recorder(ConfigurationRecorderName="srv-rec")

        ecr.create_repository(repositoryName="srv-lp-repo")
        ecr.put_lifecycle_policy(
            repositoryName="srv-lp-repo",
            lifecyclePolicyText=json.dumps({
                "rules": [{
                    "rulePriority": 1,
                    "description": "expire old untagged",
                    "selection": {"tagStatus": "untagged", "countType": "imageCountMoreThan", "countNumber": 10},
                    "action": {"type": "expire"},
                }]
            }),
        )

        rep = audit_aws_guardduty_config_ecr_lifecycle_posture(
            guardduty_client=gd,
            config_client=cfg,
            ecr_client=ecr,
            region="us-east-1",
        )
        assert rep["score"] == 100
        assert rep["grade"] == "A"
        assert rep["findings"] == []
