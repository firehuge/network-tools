"""v3410: Live zero-key CocoaPods Trunk v1 auditor + Moto AWS ECS/Kinesis/Backup posture gate."""

import pytest

from app.p4.sbom import (
    audit_aws_ecs_kinesis_backup_server_posture,
    audit_server_cocoapods_drift,
    fetch_cocoapods_pod_metadata,
)


def test_cocoapods_validation_rejects_bad_names():
    with pytest.raises(ValueError):
        fetch_cocoapods_pod_metadata("../etc/passwd")
    with pytest.raises(ValueError):
        fetch_cocoapods_pod_metadata("Alamofire/../../evil")


def test_cocoapods_live_zero_key_fetch_alamofire():
    meta = fetch_cocoapods_pod_metadata("Alamofire")
    assert meta["schema"] == "mmit.server.cocoapods_metadata.v1"
    assert meta["pod_name"] == "Alamofire"
    assert meta["latest_version"]
    assert meta["version_count"] >= 20


def test_cocoapods_drift_scoring():
    upstream = {
        "alamofire": {"latest_version": "5.10.2"},
        "kingfisher": {"latest_version": "8.1.0"},
    }
    res = audit_server_cocoapods_drift(
        [
            {"host": "192.0.2.50", "pod": "Alamofire", "version": "5.10.2"},
            {"host": "192.0.2.51", "pod": "Alamofire", "version": "4.9.1"},
            {"host": "192.0.2.52", "pod": "Kingfisher", "version": "8.1.0-beta.1"},
            {"host": "192.0.2.53", "pod": "MissingPod", "version": "1.0.0"},
        ],
        upstream,
    )
    assert res["schema"] == "mmit.server.cocoapods_drift.v1"
    assert res["pods_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert {
        "major_cocoapods_drift",
        "cocoapods_prerelease_pinned",
        "cocoapods_metadata_missing",
    }.issubset(types)


def test_moto_aws_ecs_kinesis_backup_live_sim():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        kms = boto3.client("kms", region_name="us-east-1")
        key_id = kms.create_key(Description="sim-kinesis-key")["KeyMetadata"]["KeyId"]

        ecs = boto3.client("ecs", region_name="us-east-1")
        ecs.create_cluster(clusterName="srv-ecs-plain")
        ecs.create_cluster(
            clusterName="srv-ecs-hardened",
            settings=[{"name": "containerInsights", "value": "enabled"}],
        )

        kin = boto3.client("kinesis", region_name="us-east-1")
        kin.create_stream(StreamName="srv-stream-plain", ShardCount=1)
        kin.create_stream(StreamName="srv-stream-kms", ShardCount=1)
        kin.start_stream_encryption(StreamName="srv-stream-kms", EncryptionType="KMS", KeyId=key_id)

        bkp = boto3.client("backup", region_name="us-east-1")
        bkp.create_backup_vault(BackupVaultName="srv-vault-unlocked")
        bkp.create_backup_vault(BackupVaultName="srv-vault-locked")
        bkp.put_backup_vault_lock_configuration(BackupVaultName="srv-vault-locked", MinRetentionDays=7)

        report = audit_aws_ecs_kinesis_backup_server_posture(
            ecs_client=ecs,
            kinesis_client=kin,
            backup_client=bkp,
            region="us-east-1",
        )
        assert report["schema"] == "mmit.server.aws_ecs_kinesis_backup_posture.v1"
        assert report["clusters_checked"] == 2
        assert report["streams_checked"] == 2
        assert report["vaults_checked"] == 2
        types = {f["type"] for f in report["findings"]}
        assert types == {
            "aws_ecs_container_insights_disabled",
            "aws_kinesis_stream_unencrypted",
            "aws_backup_vault_lock_disabled",
        }
        assert report["score"] == 66
        assert report["grade"] == "D"
