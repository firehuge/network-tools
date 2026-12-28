"""v3430: Live zero-key Terraform Registry Modules v1 auditor + Moto AWS ASG/Athena/GuardDuty gate."""

import pytest

from app.p4.sbom import (
    audit_aws_asg_athena_guardduty_server_posture,
    audit_server_terraform_modules_drift,
    fetch_terraform_module_metadata,
)


def test_tf_module_validation_rejects_bad_segments():
    with pytest.raises(ValueError):
        fetch_terraform_module_metadata("../evil", "vpc", "aws")
    with pytest.raises(ValueError):
        fetch_terraform_module_metadata("terraform-aws-modules", "vpc/..", "aws")


def test_tf_module_live_zero_key_fetch_aws_vpc():
    meta = fetch_terraform_module_metadata("terraform-aws-modules", "vpc", "aws")
    assert meta["schema"] == "mmit.server.terraform_module_metadata.v1"
    assert meta["module_id"] == "terraform-aws-modules/vpc/aws"
    assert meta["latest_version"]
    assert meta["downloads"] > 1000000


def test_tf_modules_drift_scoring():
    upstream = {
        "terraform-aws-modules/vpc/aws": {"latest_version": "6.9.0"},
        "terraform-aws-modules/eks/aws": {"latest_version": "21.2.0"},
    }
    res = audit_server_terraform_modules_drift(
        [
            {"repo": "infra-core", "module": "terraform-aws-modules/vpc/aws", "version": "6.9.0"},
            {"repo": "infra-core", "module": "terraform-aws-modules/vpc/aws", "version": "5.19.0"},
            {"repo": "infra-eks", "module": "terraform-aws-modules/eks/aws", "version": ">= 20.0"},
            {"repo": "infra-misc", "module": "unknown/mod/aws", "version": "1.0.0"},
        ],
        upstream,
    )
    assert res["schema"] == "mmit.server.terraform_modules_drift.v1"
    assert res["modules_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert {
        "major_terraform_module_drift",
        "terraform_module_unpinned_version",
        "terraform_module_metadata_missing",
    }.issubset(types)


def test_moto_aws_asg_athena_guardduty_live_sim():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        asg = boto3.client("autoscaling", region_name="us-east-1")
        athena = boto3.client("athena", region_name="us-east-1")
        gd = boto3.client("guardduty", region_name="us-east-1")

        asg.create_launch_configuration(
            LaunchConfigurationName="srv-lc-public",
            ImageId="ami-12345678",
            InstanceType="t3.micro",
            AssociatePublicIpAddress=True,
        )
        asg.create_launch_configuration(
            LaunchConfigurationName="srv-lc-private",
            ImageId="ami-12345678",
            InstanceType="t3.micro",
            AssociatePublicIpAddress=False,
        )

        athena.create_work_group(
            Name="srv-wg-plain",
            Configuration={"EnforceWorkGroupConfiguration": False},
        )
        athena.create_work_group(
            Name="srv-wg-hardened",
            Configuration={
                "EnforceWorkGroupConfiguration": True,
                "ResultConfiguration": {
                    "OutputLocation": "s3://sim-athena-out/",
                    "EncryptionConfiguration": {"EncryptionOption": "SSE_S3"},
                },
            },
        )

        gd.create_detector(Enable=False)

        report = audit_aws_asg_athena_guardduty_server_posture(
            autoscaling_client=asg,
            athena_client=athena,
            guardduty_client=gd,
            region="us-east-1",
        )
        assert report["schema"] == "mmit.server.aws_asg_athena_guardduty_posture.v1"
        assert report["launch_configs_checked"] == 2
        assert report["workgroups_checked"] >= 2
        assert report["detectors_checked"] == 1
        types = {f["type"] for f in report["findings"]}
        assert {
            "aws_asg_launch_config_public_ip_enabled",
            "aws_athena_workgroup_config_not_enforced",
            "aws_athena_workgroup_results_unencrypted",
            "aws_guardduty_detector_disabled",
        }.issubset(types)
        assert report["score"] <= 30
