import pytest

from app.p4.sbom import (
    audit_alpine_server_fleet_lifecycle,
    audit_aws_ssm_asg_athena_server_posture,
    fetch_alpine_linux_releases,
)


def test_live_alpine_linux_releases():
    res = fetch_alpine_linux_releases()
    assert res["schema"] == "mmit.server.alpine_linux_releases.v1"
    assert res["branch_count"] >= 20
    assert res["latest_stable"] and res["latest_stable"].count(".") == 2


def test_alpine_server_fleet_lifecycle_scoring():
    branches = {
        "v3.25": {"branch": "v3.25", "latest_version": "3.25.4", "eol_date": "2028-11-01"},
        "v3.18": {"branch": "v3.18", "latest_version": "3.18.12", "eol_date": "2025-05-09"},
    }
    rep = audit_alpine_server_fleet_lifecycle(
        [
            {"host": "192.0.2.10", "installed_version": "3.25.4"},
            {"host": "192.0.2.11", "installed_version": "3.25.0"},
            {"host": "192.0.2.12", "installed_version": "3.18.9"},
            {"host": "192.0.2.13", "installed_version": "9.9.0"},
        ],
        branches=branches,
        as_of_date="2026-12-28",
    )
    assert rep["schema"] == "mmit.server.alpine_fleet_lifecycle.v1"
    assert rep["hosts_audited"] == 4
    types = {f["type"] for f in rep["findings"]}
    assert "eol_alpine_branch" in types
    assert "alpine_point_release_drift" in types
    assert "unknown_alpine_branch" in types
    assert rep["score"] < 50


def test_moto_aws_ssm_asg_athena_findings():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ssm = boto3.client("ssm", region_name="us-east-1")
        ec2 = boto3.client("ec2", region_name="us-east-1")
        asg = boto3.client("autoscaling", region_name="us-east-1")
        ath = boto3.client("athena", region_name="us-east-1")

        ssm.put_parameter(Name="/srv/prod/db_password", Value="placeholder-val", Type="String")
        ec2.create_launch_template(
            LaunchTemplateName="srv-lt-bad",
            LaunchTemplateData={"ImageId": "ami-12345678", "InstanceType": "t3.micro"},
        )
        asg.create_auto_scaling_group(
            AutoScalingGroupName="srv-single-az-asg",
            LaunchTemplate={"LaunchTemplateName": "srv-lt-bad"},
            MinSize=1,
            MaxSize=2,
            AvailabilityZones=["us-east-1a"],
        )
        ath.create_work_group(
            Name="srv-open-wg",
            Configuration={"EnforceWorkGroupConfiguration": False},
        )

        rep = audit_aws_ssm_asg_athena_server_posture(
            ssm_client=ssm,
            autoscaling_client=asg,
            athena_client=ath,
            region="us-east-1",
        )
        assert rep["schema"] == "mmit.server.aws_ssm_asg_athena_posture.v1"
        assert rep["params_checked"] == 1
        assert rep["asgs_checked"] == 1
        assert rep["workgroups_checked"] == 1
        types = {f["type"] for f in rep["findings"]}
        assert "aws_ssm_sensitive_param_plaintext" in types
        assert "aws_asg_single_az" in types
        assert "aws_athena_workgroup_unencrypted_or_unenforced" in types
        assert rep["grade"] == "F"


def test_moto_aws_ssm_asg_athena_clean():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ssm = boto3.client("ssm", region_name="us-east-1")
        ec2 = boto3.client("ec2", region_name="us-east-1")
        asg = boto3.client("autoscaling", region_name="us-east-1")
        ath = boto3.client("athena", region_name="us-east-1")

        ssm.put_parameter(Name="/srv/prod/db_password", Value="placeholder-val", Type="SecureString")
        ec2.create_launch_template(
            LaunchTemplateName="srv-lt-good",
            LaunchTemplateData={"ImageId": "ami-12345678", "InstanceType": "t3.micro"},
        )
        asg.create_auto_scaling_group(
            AutoScalingGroupName="srv-multi-az-asg",
            LaunchTemplate={"LaunchTemplateName": "srv-lt-good"},
            MinSize=2,
            MaxSize=4,
            AvailabilityZones=["us-east-1a", "us-east-1b"],
        )
        ath.create_work_group(
            Name="srv-enc-wg",
            Configuration={
                "EnforceWorkGroupConfiguration": True,
                "ResultConfiguration": {
                    "OutputLocation": "s3://srv-athena-out/",
                    "EncryptionConfiguration": {"EncryptionOption": "SSE_S3"},
                },
            },
        )

        rep = audit_aws_ssm_asg_athena_server_posture(
            ssm_client=ssm,
            autoscaling_client=asg,
            athena_client=ath,
            region="us-east-1",
        )
        assert rep["score"] == 100
        assert rep["grade"] == "A"
        assert rep["findings"] == []
