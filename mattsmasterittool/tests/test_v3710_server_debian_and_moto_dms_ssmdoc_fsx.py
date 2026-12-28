import json

import pytest

from app.p4.sbom import (
    audit_aws_dms_ssmdoc_fsx_posture,
    audit_debian_server_fleet_lifecycle,
    fetch_debian_release_lifecycle,
)


def test_live_debian_release_lifecycle():
    res = fetch_debian_release_lifecycle()
    assert res["schema"] == "mmit.server.debian_release_lifecycle.v1"
    assert res["cycle_count"] >= 10
    assert "12" in res["by_cycle"]


def test_debian_server_fleet_lifecycle_scoring():
    by_cycle = {
        "13": {"cycle": "13", "codename": "Trixie", "eol": "2030-06-30", "eol_flag": False, "latest": "13.8"},
        "12": {"cycle": "12", "codename": "Bookworm", "eol": "2028-06-30", "eol_flag": False, "latest": "12.15"},
        "11": {"cycle": "11", "codename": "Bullseye", "eol": "2026-08-31", "eol_flag": False, "latest": "11.11"},
    }
    rep = audit_debian_server_fleet_lifecycle(
        [
            {"host": "192.0.2.10", "installed_version": "13.8"},
            {"host": "192.0.2.11", "installed_version": "12.9"},
            {"host": "192.0.2.12", "installed_version": "11.11"},
            {"host": "192.0.2.13", "installed_version": "9.13"},
        ],
        by_cycle=by_cycle,
        as_of_date="2026-12-28",
    )
    assert rep["schema"] == "mmit.server.debian_fleet_lifecycle.v1"
    assert rep["hosts_audited"] == 4
    types = {f["type"] for f in rep["findings"]}
    assert "debian_point_release_drift" in types
    assert "debian_eol_release" in types
    assert "debian_eol_or_unknown_cycle" in types
    assert rep["grade"] == "F"


def test_moto_aws_dms_ssmdoc_fsx_findings():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        dms = boto3.client("dms", region_name="us-east-1")
        ssm = boto3.client("ssm", region_name="us-east-1")
        ec2 = boto3.client("ec2", region_name="us-east-1")
        fsx = boto3.client("fsx", region_name="us-east-1")

        dms.create_replication_instance(
            ReplicationInstanceIdentifier="srv-dms-open",
            ReplicationInstanceClass="dms.t3.medium",
            PubliclyAccessible=True,
            AutoMinorVersionUpgrade=False,
            MultiAZ=False,
        )
        doc_body = json.dumps({"schemaVersion": "2.2", "description": "ops", "mainSteps": []})
        ssm.create_document(Content=doc_body, Name="srv-doc-public", DocumentType="Command")
        ssm.modify_document_permission(Name="srv-doc-public", PermissionType="Share", AccountIdsToAdd=["all"])

        vpc = ec2.create_vpc(CidrBlock="10.71.0.0/16")["Vpc"]["VpcId"]
        sn = ec2.create_subnet(VpcId=vpc, CidrBlock="10.71.1.0/24")["Subnet"]["SubnetId"]
        fsx.create_file_system(
            FileSystemType="WINDOWS",
            StorageCapacity=32,
            SubnetIds=[sn],
            WindowsConfiguration={
                "ThroughputCapacity": 32,
                "AutomaticBackupRetentionDays": 0,
                "CopyTagsToBackups": False,
            },
        )

        rep = audit_aws_dms_ssmdoc_fsx_posture(
            dms_client=dms,
            ssm_client=ssm,
            fsx_client=fsx,
            region="us-east-1",
        )
        assert rep["schema"] == "mmit.server.aws_dms_ssmdoc_fsx_posture.v1"
        assert rep["dms_instances_checked"] == 1
        assert rep["ssm_docs_checked"] == 1
        assert rep["fsx_filesystems_checked"] == 1
        types = {f["type"] for f in rep["findings"]}
        assert "aws_dms_instance_publicly_accessible" in types
        assert "aws_dms_auto_minor_upgrade_disabled" in types
        assert "aws_dms_not_multi_az" in types
        assert "aws_ssm_document_shared_publicly" in types
        assert "aws_fsx_no_kms_key" in types
        assert "aws_fsx_short_backup_retention" in types
        assert "aws_fsx_copy_tags_to_backups_disabled" in types
        assert rep["score"] == 0


def test_moto_aws_dms_ssmdoc_fsx_clean():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        dms = boto3.client("dms", region_name="us-east-1")
        ssm = boto3.client("ssm", region_name="us-east-1")
        ec2 = boto3.client("ec2", region_name="us-east-1")
        fsx = boto3.client("fsx", region_name="us-east-1")

        dms.create_replication_instance(
            ReplicationInstanceIdentifier="srv-dms-hardened",
            ReplicationInstanceClass="dms.t3.medium",
            PubliclyAccessible=False,
            AutoMinorVersionUpgrade=True,
            MultiAZ=True,
        )
        doc_body = json.dumps({"schemaVersion": "2.2", "description": "ops", "mainSteps": []})
        ssm.create_document(Content=doc_body, Name="srv-doc-private", DocumentType="Command")

        vpc = ec2.create_vpc(CidrBlock="10.72.0.0/16")["Vpc"]["VpcId"]
        sn = ec2.create_subnet(VpcId=vpc, CidrBlock="10.72.1.0/24")["Subnet"]["SubnetId"]
        fsx.create_file_system(
            FileSystemType="WINDOWS",
            StorageCapacity=32,
            SubnetIds=[sn],
            KmsKeyId="arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012",
            WindowsConfiguration={
                "ThroughputCapacity": 32,
                "AutomaticBackupRetentionDays": 14,
                "CopyTagsToBackups": True,
            },
        )

        rep = audit_aws_dms_ssmdoc_fsx_posture(
            dms_client=dms,
            ssm_client=ssm,
            fsx_client=fsx,
            region="us-east-1",
        )
        assert rep["score"] == 100
        assert rep["grade"] == "A"
        assert rep["findings"] == []
