import pytest

from app.p4.patching import (
    audit_aws_kms_rot_cw_alarms_efs_enc_posture,
    audit_php_server_fleet_lifecycle,
    fetch_php_active_releases,
)


def test_live_php_active_releases():
    res = fetch_php_active_releases()
    assert res["schema"] == "mmit.server.php_active_releases.v1"
    assert res["active_branch_count"] >= 2
    first = res["branches"][res["active_branches"][0]]
    assert first["version"] and "." in first["version"]
    assert len(first["tar_gz_sha256"]) == 64


def test_php_server_fleet_lifecycle_scoring():
    active = {
        "8.2": {"branch": "8.2", "version": "8.2.37", "is_security_release": True},
        "8.4": {"branch": "8.4", "version": "8.4.12", "is_security_release": False},
    }
    rep = audit_php_server_fleet_lifecycle(
        [
            {"host": "192.0.2.10", "installed_version": "8.4.12"},
            {"host": "192.0.2.11", "installed_version": "8.2.35"},
            {"host": "192.0.2.12", "installed_version": "8.4.11"},
            {"host": "192.0.2.13", "installed_version": "7.4.33"},
        ],
        active_branches=active,
    )
    assert rep["schema"] == "mmit.server.php_fleet_lifecycle.v1"
    assert rep["hosts_audited"] == 4
    types = {f["type"] for f in rep["findings"]}
    assert "eol_php_branch" in types
    assert "php_security_or_patch_drift" in types
    assert rep["score"] < 50


def test_moto_aws_kms_rot_cw_alarms_efs_enc_findings():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        kms = boto3.client("kms", region_name="us-east-1")
        cw = boto3.client("cloudwatch", region_name="us-east-1")
        efs = boto3.client("efs", region_name="us-east-1")

        kms.create_key(Description="srv-no-rot-cmk")
        efs.create_file_system(CreationToken="srv-efs-unenc", Encrypted=False)

        rep = audit_aws_kms_rot_cw_alarms_efs_enc_posture(
            kms_client=kms,
            cloudwatch_client=cw,
            efs_client=efs,
            region="us-east-1",
        )
        assert rep["schema"] == "mmit.server.aws_kms_rot_cw_alarms_efs_enc_posture.v1"
        assert rep["cmks_checked"] == 1
        assert rep["alarms_checked"] == 0
        assert rep["efs_checked"] == 1
        types = {f["type"] for f in rep["findings"]}
        assert "aws_kms_cmk_rotation_disabled" in types
        assert "aws_cloudwatch_no_alarms_configured" in types
        assert "aws_efs_filesystem_unencrypted" in types
        assert rep["score"] < 60


def test_moto_aws_kms_rot_cw_alarms_efs_enc_clean():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        kms = boto3.client("kms", region_name="us-east-1")
        cw = boto3.client("cloudwatch", region_name="us-east-1")
        efs = boto3.client("efs", region_name="us-east-1")

        kid = kms.create_key(Description="srv-rot-cmk")["KeyMetadata"]["KeyId"]
        kms.enable_key_rotation(KeyId=kid)
        cw.put_metric_alarm(
            AlarmName="srv-high-cpu",
            Namespace="AWS/EC2",
            MetricName="CPUUtilization",
            Statistic="Average",
            Period=300,
            EvaluationPeriods=1,
            Threshold=85.0,
            ComparisonOperator="GreaterThanThreshold",
            ActionsEnabled=True,
            AlarmActions=["arn:aws:sns:us-east-1:123456789012:srv-alerts"],
        )
        efs.create_file_system(CreationToken="srv-efs-enc", Encrypted=True)

        rep = audit_aws_kms_rot_cw_alarms_efs_enc_posture(
            kms_client=kms,
            cloudwatch_client=cw,
            efs_client=efs,
            region="us-east-1",
        )
        assert rep["score"] == 100
        assert rep["grade"] == "A"
        assert rep["findings"] == []
