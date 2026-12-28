"""v3460: Live zero-key JetBrains Marketplace auditor + Moto AWS EC2 EBS-default/IMDSv2/Snapshot gate."""

import pytest

from app.p4.patching import (
    audit_aws_ec2_ebs_default_imds_server_posture,
    audit_server_jetbrains_plugins_drift,
    fetch_jetbrains_plugin_updates,
)


def test_jetbrains_validation_rejects_bad_ids():
    with pytest.raises(ValueError):
        fetch_jetbrains_plugin_updates("../evil")
    with pytest.raises(ValueError):
        fetch_jetbrains_plugin_updates("0")


def test_jetbrains_live_zero_key_fetch_ideavim():
    meta = fetch_jetbrains_plugin_updates(164)
    assert meta["schema"] == "mmit.server.jetbrains_plugin_metadata.v1"
    assert meta["plugin_id"] == "164"
    assert meta["latest_version"]
    assert meta["updates_sampled"] >= 1


def test_jetbrains_plugins_drift_scoring():
    upstream = {
        "164": {"latest_version": "2.50.0", "approved": True},
        "999": {"latest_version": "1.0.0", "approved": False},
    }
    res = audit_server_jetbrains_plugins_drift(
        [
            {"host": "192.0.2.90", "plugin_id": "164", "version": "2.50.0"},
            {"host": "192.0.2.91", "plugin_id": "164", "version": "1.10.0"},
            {"host": "192.0.2.92", "plugin_id": "999", "version": "1.0.0"},
            {"host": "192.0.2.93", "plugin_id": "777", "version": "0.1.0"},
        ],
        upstream,
    )
    assert res["schema"] == "mmit.server.jetbrains_plugins_drift.v1"
    assert res["plugins_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert types == {
        "major_jetbrains_plugin_drift",
        "jetbrains_plugin_unapproved",
        "jetbrains_plugin_metadata_missing",
    }


def test_moto_aws_ec2_ebs_default_imds_snapshots_live_sim():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")

        # 1 IMDSv1-allowed instance + 1 IMDSv2-required instance
        ec2.run_instances(
            ImageId="ami-12345678",
            MinCount=1,
            MaxCount=1,
            InstanceType="t3.micro",
            MetadataOptions={"HttpTokens": "optional"},
        )
        ec2.run_instances(
            ImageId="ami-12345678",
            MinCount=1,
            MaxCount=1,
            InstanceType="t3.micro",
            MetadataOptions={"HttpTokens": "required"},
        )

        # Create 1 public EBS snapshot + 1 private snapshot
        vol_id = ec2.create_volume(AvailabilityZone="us-east-1a", Size=10)["VolumeId"]
        snap_pub = ec2.create_snapshot(VolumeId=vol_id, Description="sim-pub")["SnapshotId"]
        ec2.modify_snapshot_attribute(
            SnapshotId=snap_pub,
            Attribute="createVolumePermission",
            OperationType="add",
            GroupNames=["all"],
        )
        snap_priv = ec2.create_snapshot(VolumeId=vol_id, Description="sim-priv")["SnapshotId"]

        report = audit_aws_ec2_ebs_default_imds_server_posture(
            ec2_client=ec2,
            region="us-east-1",
            snapshot_ids=[snap_pub, snap_priv],
        )
        assert report["schema"] == "mmit.server.aws_ec2_ebs_imds_posture.v1"
        assert report["instances_checked"] == 2
        assert report["snapshots_checked"] == 2
        types = {f["type"] for f in report["findings"]}
        assert types == {
            "aws_ec2_ebs_encryption_by_default_disabled",
            "aws_ec2_imdsv2_not_required",
            "aws_ebs_snapshot_publicly_shared",
        }
        assert report["score"] == 34
        assert report["grade"] == "F"
