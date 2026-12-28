import pytest

from app.p4.sbom import (
    audit_aws_ddb_kms_sm_rot_ebs_snap_posture,
    audit_golang_server_fleet_drift,
    fetch_golang_supported_releases,
)


def test_live_golang_supported_releases():
    res = fetch_golang_supported_releases()
    assert res["schema"] == "mmit.server.golang_supported_releases.v1"
    assert res["latest_version"] and "." in res["latest_version"]
    assert len(res["supported_series"]) >= 2
    first = res["supported_by_series"][res["supported_series"][0]]
    assert len(first["linux_amd64_sha256"]) == 64


def test_golang_server_fleet_drift_scoring():
    supported = {
        "1.27": {"series": "1.27", "version": "1.27.5", "linux_amd64_sha256": "a" * 64},
        "1.26": {"series": "1.26", "version": "1.26.12", "linux_amd64_sha256": "b" * 64},
    }
    rep = audit_golang_server_fleet_drift(
        [
            {"host": "192.0.2.10", "installed_version": "go1.27.5", "installed_sha256": "a" * 64},
            {"host": "192.0.2.11", "installed_version": "go1.27.1"},
            {"host": "192.0.2.12", "installed_version": "go1.22.9"},
            {"host": "192.0.2.13", "installed_version": "go1.27.5", "installed_sha256": "f" * 64},
        ],
        supported_by_series=supported,
    )
    assert rep["schema"] == "mmit.server.golang_fleet_drift.v1"
    assert rep["hosts_audited"] == 4
    types = {f["type"] for f in rep["findings"]}
    assert "eol_golang_series" in types
    assert "golang_patch_drift" in types
    assert "golang_archive_sha256_mismatch" in types
    assert rep["grade"] == "F"


def test_moto_aws_ddb_kms_sm_rot_ebs_snap_findings():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ddb = boto3.client("dynamodb", region_name="us-east-1")
        sm = boto3.client("secretsmanager", region_name="us-east-1")
        ec2 = boto3.client("ec2", region_name="us-east-1")

        ddb.create_table(
            TableName="srv-plain-tbl",
            KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        sm.create_secret(Name="srv-static-secret", SecretString="placeholder-value")
        vol_id = ec2.create_volume(AvailabilityZone="us-east-1a", Size=10, Encrypted=False)["VolumeId"]
        snap_id = ec2.create_snapshot(VolumeId=vol_id, Description="srv-unenc-snap")["SnapshotId"]

        rep = audit_aws_ddb_kms_sm_rot_ebs_snap_posture(
            dynamodb_client=ddb,
            secretsmanager_client=sm,
            ec2_client=ec2,
            region="us-east-1",
            snapshot_ids=[snap_id],
        )
        assert rep["schema"] == "mmit.server.aws_ddb_kms_sm_rot_ebs_snap_posture.v1"
        assert rep["tables_checked"] == 1
        assert rep["secrets_checked"] == 1
        assert rep["snapshots_checked"] == 1
        types = {f["type"] for f in rep["findings"]}
        assert "aws_dynamodb_table_missing_kms_encryption" in types
        assert "aws_secretsmanager_rotation_disabled" in types
        assert "aws_ebs_snapshot_unencrypted" in types
        assert rep["score"] < 60


def test_moto_aws_ddb_kms_sm_rot_ebs_snap_clean():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ddb = boto3.client("dynamodb", region_name="us-east-1")
        sm = boto3.client("secretsmanager", region_name="us-east-1")
        ec2 = boto3.client("ec2", region_name="us-east-1")

        ddb.create_table(
            TableName="srv-kms-tbl",
            KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
            SSESpecification={"Enabled": True, "SSEType": "KMS"},
        )
        vol_id = ec2.create_volume(AvailabilityZone="us-east-1a", Size=10, Encrypted=True)["VolumeId"]
        snap_id = ec2.create_snapshot(VolumeId=vol_id, Description="srv-enc-snap")["SnapshotId"]

        rep = audit_aws_ddb_kms_sm_rot_ebs_snap_posture(
            dynamodb_client=ddb,
            secretsmanager_client=sm,
            ec2_client=ec2,
            region="us-east-1",
            snapshot_ids=[snap_id],
        )
        assert rep["score"] == 100
        assert rep["grade"] == "A"
        assert rep["findings"] == []
