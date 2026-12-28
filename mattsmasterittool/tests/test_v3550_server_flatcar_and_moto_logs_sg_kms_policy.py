"""v3550: Live zero-key Flatcar Container Linux auditor + Moto AWS Logs Retention/SG Admin/KMS Policy gate."""

import json
import pytest

from app.p4.sbom import (
    audit_aws_logs_retention_sg_admin_kms_policy_posture,
    audit_server_flatcar_hosts_drift,
    fetch_flatcar_linux_channel,
)


def test_flatcar_validation_rejects_unknown_channel():
    with pytest.raises(ValueError):
        fetch_flatcar_linux_channel("../evil")
    with pytest.raises(ValueError):
        fetch_flatcar_linux_channel("nightly")


def test_flatcar_live_zero_key_fetch_stable():
    meta = fetch_flatcar_linux_channel("stable")
    assert meta["schema"] == "mmit.server.flatcar_channel_metadata.v1"
    assert meta["channel"] == "stable"
    assert meta["latest_version"]
    assert meta["kernel_version"]


def test_flatcar_hosts_drift_scoring():
    upstream = {
        "stable": {"latest_version": "4757.2.6"},
    }
    res = audit_server_flatcar_hosts_drift(
        [
            {"host": "192.0.2.180", "channel": "stable", "version": "4757.2.6"},
            {"host": "192.0.2.181", "channel": "stable", "version": "4459.2.1"},
            {"host": "192.0.2.182", "channel": "stable", "version": "4757.2.5"},
            {"host": "192.0.2.183", "channel": "lts", "version": "4757.2.6"},
        ],
        upstream,
    )
    assert res["schema"] == "mmit.server.flatcar_hosts_drift.v1"
    assert res["hosts_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert types == {
        "major_flatcar_release_drift",
        "minor_or_patch_flatcar_release_drift",
        "flatcar_channel_metadata_missing",
    }


def test_moto_aws_logs_retention_sg_admin_kms_policy_live_sim():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        logs = boto3.client("logs", region_name="us-east-1")
        ec2 = boto3.client("ec2", region_name="us-east-1")
        kms = boto3.client("kms", region_name="us-east-1")

        # 1 CloudWatch Log Group with no retention policy
        logs.create_log_group(logGroupName="/mmit/sim/forever")

        # 1 EC2 Security Group open to 0.0.0.0/0 on SSH 22
        vpc_id = ec2.create_vpc(CidrBlock="10.202.0.0/16")["Vpc"]["VpcId"]
        sg_id = ec2.create_security_group(GroupName="mmit-sim-open-ssh", Description="sim", VpcId=vpc_id)["GroupId"]
        ec2.authorize_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=[{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
        )

        # 1 KMS CMK with unconditioned wildcard key policy
        kms.create_key(
            Description="mmit-sim-wild-key",
            Policy=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "kms:*", "Resource": "*"}],
            }),
        )

        report = audit_aws_logs_retention_sg_admin_kms_policy_posture(
            logs_client=logs,
            ec2_client=ec2,
            kms_client=kms,
            region="us-east-1",
        )
        assert report["schema"] == "mmit.server.aws_logs_ret_sg_admin_kms_pol_posture.v1"
        assert report["log_groups_checked"] == 1
        assert report["sgs_checked"] >= 1
        assert report["keys_checked"] == 1
        types = {f["type"] for f in report["findings"]}
        assert types == {
            "aws_cloudwatch_log_group_no_retention_policy",
            "aws_ec2_sg_open_admin_port_world",
            "aws_kms_key_policy_wildcard_principal",
        }
        assert report["score"] == 32
        assert report["grade"] == "F"
