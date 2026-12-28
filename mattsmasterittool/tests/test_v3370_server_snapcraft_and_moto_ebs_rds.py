"""v3370: Live zero-key Canonical Snapcraft Store v2 server snap auditor + Moto AWS EBS/RDS server posture gate."""

import pytest

from app.p4.sbom import (
    audit_aws_ebs_and_rds_server_posture,
    audit_server_snapcraft_snaps_drift,
    fetch_snapcraft_snap_metadata,
)


def test_snapcraft_validation_rejects_bad_inputs():
    with pytest.raises(ValueError):
        fetch_snapcraft_snap_metadata("../etc/passwd")
    with pytest.raises(ValueError):
        fetch_snapcraft_snap_metadata("core24", architecture="amd64/../../evil")


def test_snapcraft_live_zero_key_fetch_core24():
    meta = fetch_snapcraft_snap_metadata("core24", architecture="amd64")
    assert meta["schema"] == "mmit.server.snapcraft_metadata.v1"
    assert meta["name"] == "core24"
    assert meta["publisher_validation"] == "verified"
    assert "latest/stable" in meta["channels"]
    assert meta["channels"]["latest/stable"]["revision"] > 0


def test_snapcraft_server_drift_scoring():
    upstream = {
        "core24": {
            "publisher_username": "canonical",
            "publisher_validation": "verified",
            "channels": {
                "latest/stable": {"version": "20261106", "revision": 2322},
            },
        },
        "custom-agent": {
            "publisher_username": "community-dev",
            "publisher_validation": "unproven",
            "channels": {
                "latest/stable": {"version": "1.2.0", "revision": 12},
            },
        },
    }
    res = audit_server_snapcraft_snaps_drift(
        [
            {"host": "192.0.2.10", "snap": "core24", "channel": "latest/stable", "confinement": "strict", "version": "20261106", "revision": 2322},
            {"host": "192.0.2.11", "snap": "core24", "channel": "latest/stable", "confinement": "strict", "version": "20260101", "revision": 1900},
            {"host": "192.0.2.12", "snap": "custom-agent", "channel": "latest/edge", "confinement": "devmode", "version": "1.2.0", "revision": 12},
            {"host": "192.0.2.13", "snap": "missing-snap", "channel": "latest/stable", "confinement": "strict", "version": "0.1", "revision": 1},
        ],
        upstream,
    )
    assert res["schema"] == "mmit.server.snapcraft_snaps_drift.v1"
    assert res["snaps_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert {
        "snapcraft_revision_or_version_drift",
        "snapcraft_devmode_confinement",
        "snapcraft_non_stable_risk_channel",
        "snapcraft_unverified_publisher",
        "snapcraft_metadata_missing",
    }.issubset(types)


def test_moto_aws_ebs_and_rds_server_posture_live_sim():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        rds = boto3.client("rds", region_name="us-east-1")

        # Plant 1 encrypted + 1 unencrypted EBS volume
        ec2.create_volume(AvailabilityZone="us-east-1a", Size=20, Encrypted=True)
        ec2.create_volume(AvailabilityZone="us-east-1a", Size=50, Encrypted=False)

        # Plant 1 hardened RDS + 1 exposed/unencrypted/short-retention RDS
        rds.create_db_instance(
            DBInstanceIdentifier="srv-db-hardened",
            DBInstanceClass="db.t3.micro",
            Engine="postgres",
            MasterUsername="svc_ops",
            MasterUserPassword="SimTestPassword123!",
            PubliclyAccessible=False,
            StorageEncrypted=True,
            BackupRetentionPeriod=14,
        )
        rds.create_db_instance(
            DBInstanceIdentifier="srv-db-exposed",
            DBInstanceClass="db.t3.micro",
            Engine="postgres",
            MasterUsername="svc_ops",
            MasterUserPassword="SimTestPassword123!",
            PubliclyAccessible=True,
            StorageEncrypted=False,
            BackupRetentionPeriod=1,
        )

        report = audit_aws_ebs_and_rds_server_posture(ec2_client=ec2, rds_client=rds, region="us-east-1")
        assert report["schema"] == "mmit.server.aws_ebs_rds_posture.v1"
        assert report["volumes_checked"] == 2
        assert report["dbs_checked"] == 2
        types = {f["type"] for f in report["findings"]}
        assert types == {
            "aws_ebs_volume_unencrypted",
            "aws_rds_publicly_accessible",
            "aws_rds_storage_unencrypted",
            "aws_rds_backup_retention_short",
        }
        assert report["score"] < 40
