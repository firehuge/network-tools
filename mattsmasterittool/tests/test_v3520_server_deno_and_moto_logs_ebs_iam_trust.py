"""v3520: Live zero-key Deno Runtime release auditor + Moto AWS Logs KMS/Unattached EBS/IAM Trust gate."""

import json
import pytest

from app.p4.patching import (
    audit_aws_logs_kms_ebs_orphan_iam_trust_posture,
    audit_server_deno_runtimes_drift,
    fetch_deno_runtime_release,
)


def test_deno_validation_rejects_unknown_channel():
    with pytest.raises(ValueError):
        fetch_deno_runtime_release("../evil")
    with pytest.raises(ValueError):
        fetch_deno_runtime_release("nightly")


def test_deno_live_zero_key_fetch_stable():
    meta = fetch_deno_runtime_release("stable")
    assert meta["schema"] == "mmit.server.deno_release_metadata.v1"
    assert meta["channel"] == "stable"
    assert meta["latest_version"]
    assert meta["tag"].startswith("v")


def test_deno_runtimes_drift_scoring():
    upstream = {
        "stable": {"latest_version": "2.9.10"},
    }
    res = audit_server_deno_runtimes_drift(
        [
            {"host": "192.0.2.150", "channel": "stable", "version": "2.9.10"},
            {"host": "192.0.2.151", "channel": "stable", "version": "1.46.0"},
            {"host": "192.0.2.152", "channel": "stable", "version": "2.9.2"},
            {"host": "192.0.2.153", "channel": "canary", "version": "2.9.10"},
        ],
        upstream,
    )
    assert res["schema"] == "mmit.server.deno_runtimes_drift.v1"
    assert res["hosts_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert types == {
        "major_deno_runtime_drift",
        "minor_or_patch_deno_runtime_drift",
        "deno_release_metadata_missing",
    }


def test_moto_aws_logs_kms_ebs_orphan_iam_trust_live_sim():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        logs = boto3.client("logs", region_name="us-east-1")
        ec2 = boto3.client("ec2", region_name="us-east-1")
        iam = boto3.client("iam", region_name="us-east-1")

        # 1 CloudWatch Log Group without KMS
        logs.create_log_group(logGroupName="/mmit/sim/unencrypted")

        # 1 unattached EBS volume
        ec2.create_volume(AvailabilityZone="us-east-1a", Size=25)

        # 1 IAM role with unconditioned wildcard trust principal
        iam.create_role(
            RoleName="svc-ops-wild-role",
            AssumeRolePolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Principal": {"AWS": "*"},
                    "Action": "sts:AssumeRole",
                }],
            }),
        )

        report = audit_aws_logs_kms_ebs_orphan_iam_trust_posture(
            logs_client=logs,
            ec2_client=ec2,
            iam_client=iam,
            region="us-east-1",
        )
        assert report["schema"] == "mmit.server.aws_logs_kms_ebs_iam_trust_posture.v1"
        assert report["log_groups_checked"] == 1
        assert report["volumes_checked"] == 1
        assert report["roles_checked"] == 1
        types = {f["type"] for f in report["findings"]}
        assert types == {
            "aws_cloudwatch_log_group_missing_kms",
            "aws_ebs_unattached_volume_finops_hygiene",
            "aws_iam_role_unconditioned_wildcard_trust",
        }
        assert report["score"] == 44
        assert report["grade"] == "F"
