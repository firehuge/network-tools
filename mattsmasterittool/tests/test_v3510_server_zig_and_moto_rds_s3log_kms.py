"""v3510: Live zero-key Zig Compiler release auditor + Moto AWS RDS Backup/S3 Logging/KMS State gate."""

import pytest

from app.p4.sbom import (
    audit_aws_rds_backup_s3_logging_kms_state_posture,
    audit_server_zig_toolchains_drift,
    fetch_zig_release_index,
)


def test_zig_validation_rejects_unknown_arch():
    with pytest.raises(ValueError):
        fetch_zig_release_index("../evil")
    with pytest.raises(ValueError):
        fetch_zig_release_index("mips64-linux")


def test_zig_live_zero_key_fetch_x86_64_linux():
    meta = fetch_zig_release_index("x86_64-linux")
    assert meta["schema"] == "mmit.server.zig_release_metadata.v1"
    assert meta["arch"] == "x86_64-linux"
    assert meta["latest_version"]
    assert len(meta["sha256"]) == 64


def test_zig_toolchains_drift_scoring():
    upstream = {
        "x86_64-linux": {"latest_version": "0.17.1", "sha256": "c" * 64},
    }
    res = audit_server_zig_toolchains_drift(
        [
            {"host": "192.0.2.140", "arch": "x86_64-linux", "version": "0.17.1", "sha256": "c" * 64},
            {"host": "192.0.2.141", "arch": "x86_64-linux", "version": "0.17.1", "sha256": "d" * 64},
            {"host": "192.0.2.142", "arch": "x86_64-linux", "version": "0.13.0"},
            {"host": "192.0.2.143", "arch": "aarch64-linux", "version": "0.17.1"},
        ],
        upstream,
    )
    assert res["schema"] == "mmit.server.zig_toolchains_drift.v1"
    assert res["hosts_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert types == {
        "zig_toolchain_sha256_mismatch",
        "major_zig_toolchain_drift",
        "zig_release_metadata_missing",
    }


def test_moto_aws_rds_backup_s3_logging_kms_state_live_sim():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        rds = boto3.client("rds", region_name="us-east-1")
        s3 = boto3.client("s3", region_name="us-east-1")
        kms = boto3.client("kms", region_name="us-east-1")

        # 1 RDS with 1-day backup retention and no deletion protection
        rds.create_db_instance(
            DBInstanceIdentifier="mmit-sim-db",
            DBInstanceClass="db.t3.micro",
            Engine="postgres",
            MasterUsername="simadmin",
            MasterUserPassword="SimPassword1234",
            BackupRetentionPeriod=1,
            DeletionProtection=False,
        )

        # 1 S3 bucket with no server access logging
        s3.create_bucket(Bucket="mmit-sim-unlogged-bkt")

        # 1 KMS CMK scheduled for deletion
        kid = kms.create_key(Description="mmit-sim-key")["KeyMetadata"]["KeyId"]
        kms.schedule_key_deletion(KeyId=kid, PendingWindowInDays=7)

        report = audit_aws_rds_backup_s3_logging_kms_state_posture(
            rds_client=rds,
            s3_client=s3,
            kms_client=kms,
            region="us-east-1",
            min_backup_days=7,
        )
        assert report["schema"] == "mmit.server.aws_rds_backup_s3_log_kms_posture.v1"
        assert report["dbs_checked"] == 1
        assert report["buckets_checked"] == 1
        assert report["keys_checked"] == 1
        types = {f["type"] for f in report["findings"]}
        assert types == {
            "aws_rds_backup_retention_below_policy",
            "aws_rds_deletion_protection_disabled",
            "aws_s3_server_access_logging_disabled",
            "aws_kms_cmk_unavailable_state",
        }
        assert report["score"] == 48
        assert report["grade"] == "F"
